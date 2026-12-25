package main

import (
	"bufio"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- 계정 ----------

type User struct {
	Username   string `json:"username"`
	Salt       string `json:"salt"`
	Hash       string `json:"hash"`
	Iter       int    `json:"iter"`
	MustChange bool   `json:"must_change"`
}

const pbkdfIter = 210000

func hashPassword(pw string, salt []byte, iter int) string {
	k, _ := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	return hex.EncodeToString(k)
}

func newUser(name, pw string, mustChange bool) *User {
	salt := randHex(16)
	sb, _ := hex.DecodeString(salt)
	return &User{Username: name, Salt: salt, Hash: hashPassword(pw, sb, pbkdfIter), Iter: pbkdfIter, MustChange: mustChange}
}

func (u *User) check(pw string) bool {
	sb, _ := hex.DecodeString(u.Salt)
	got := hashPassword(pw, sb, u.Iter)
	return subtle.ConstantTimeCompare([]byte(got), []byte(u.Hash)) == 1
}

type session struct {
	user string
	exp  time.Time
}

type failRec struct {
	n     int
	until time.Time
}

type AuditEntry struct {
	Time   time.Time `json:"time"`
	User   string    `json:"user"`
	IP     string    `json:"ip"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}

type Admin struct {
	waf       *WAF
	sites     *SiteManager
	dir       string
	adminAddr string

	mu       sync.Mutex
	users    map[string]*User
	sessions map[string]*session
	fails    map[string]*failRec
	audit    []AuditEntry
	auditF   *os.File

	mux *http.ServeMux
}

type ctxKey struct{}

const sessionCookie = "mywaf_session"
const sessionTTL = 8 * time.Hour

func NewAdmin(dir string, waf *WAF, sites *SiteManager, adminAddr string, web fs.FS) (*Admin, error) {
	a := &Admin{waf: waf, sites: sites, dir: dir, adminAddr: adminAddr,
		users: map[string]*User{}, sessions: map[string]*session{}, fails: map[string]*failRec{}}

	var list []*User
	if err := readJSON(filepath.Join(dir, "users.json"), &list); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, u := range list {
		a.users[u.Username] = u
	}
	if len(a.users) == 0 {
		a.users["admin"] = newUser("admin", "admin", true)
		log.Printf("초기 계정 admin / admin 생성 — 첫 로그인 시 비밀번호를 바꿔야 합니다")
		if err := a.saveUsers(); err != nil {
			return nil, err
		}
	}
	a.loadAudit()
	f, err := os.OpenFile(filepath.Join(dir, "audit.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	a.auditF = f

	m := http.NewServeMux()
	m.HandleFunc("GET /api/health", a.health)
	m.HandleFunc("POST /api/login", a.login)
	m.HandleFunc("POST /api/logout", a.auth(true, a.logout))
	m.HandleFunc("GET /api/me", a.auth(true, a.me))
	m.HandleFunc("PUT /api/password", a.auth(true, a.password))
	m.HandleFunc("GET /api/meta", a.auth(false, a.meta))
	m.HandleFunc("GET /api/stats", a.auth(false, a.stats))
	m.HandleFunc("GET /api/events", a.auth(false, a.events))
	m.HandleFunc("GET /api/events/{id}", a.auth(false, a.event))
	m.HandleFunc("GET /api/stream", a.auth(false, a.stream))
	m.HandleFunc("GET /api/rules", a.auth(false, a.rulesList))
	m.HandleFunc("POST /api/rules", a.auth(false, a.ruleCreate))
	m.HandleFunc("PUT /api/rules/{id}", a.auth(false, a.ruleUpdate))
	m.HandleFunc("DELETE /api/rules/{id}", a.auth(false, a.ruleDelete))
	m.HandleFunc("POST /api/rules/test", a.auth(false, a.ruleTest))
	m.HandleFunc("GET /api/sites", a.auth(false, a.sitesList))
	m.HandleFunc("POST /api/sites", a.auth(false, a.siteCreate))
	m.HandleFunc("PUT /api/sites/{id}", a.auth(false, a.siteUpdate))
	m.HandleFunc("DELETE /api/sites/{id}", a.auth(false, a.siteDelete))
	m.HandleFunc("GET /api/policy", a.auth(false, a.policyGet))
	m.HandleFunc("PUT /api/policy", a.auth(false, a.policyPut))
	m.HandleFunc("POST /api/ipblock", a.auth(false, a.ipblock))
	m.HandleFunc("GET /api/audit", a.auth(false, a.auditList))
	m.Handle("GET /", http.FileServerFS(web))
	a.mux = m

	go func() { // 만료 세션 정리
		for range time.Tick(10 * time.Minute) {
			a.mu.Lock()
			for k, s := range a.sessions {
				if time.Now().After(s.exp) {
					delete(a.sessions, k)
				}
			}
			a.mu.Unlock()
		}
	}()
	return a, nil
}

func (a *Admin) saveUsers() error {
	list := make([]*User, 0, len(a.users))
	for _, u := range a.users {
		list = append(list, u)
	}
	return writeJSON(filepath.Join(a.dir, "users.json"), list)
}

func (a *Admin) loadAudit() {
	f, err := os.Open(filepath.Join(a.dir, "audit.jsonl"))
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e AuditEntry
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			a.audit = append(a.audit, e)
		}
	}
	if len(a.audit) > 500 {
		a.audit = slices.Clone(a.audit[len(a.audit)-500:])
	}
}

func (a *Admin) logAudit(r *http.Request, action, detail string) {
	e := AuditEntry{Time: time.Now(), User: userOf(r), IP: clientIP(r), Action: action, Detail: detail}
	line, _ := json.Marshal(e)
	a.mu.Lock()
	a.audit = append(a.audit, e)
	if len(a.audit) > 1000 {
		a.audit = slices.Clone(a.audit[500:])
	}
	_, _ = a.auditF.Write(append(line, '\n'))
	a.mu.Unlock()
	log.Printf("감사: %s %s %s", e.User, action, detail)
}

// ---------- 공통 보안 처리 ----------

func (a *Admin) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	// 콘솔이 고른 언어(X-MyWAF-Lang: en)를 응답 쪽에 실어 fail() 이 그 언어로 오류를 쓰게 한다
	w := &langRW{ResponseWriter: rw, en: r.Header.Get("X-MyWAF-Lang") == "en"}
	h := w.Header()
	h.Set("X-Frame-Options", "DENY")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")

	// ① 관리 콘솔은 허용된 IP 에서만
	if !ipIn(a.waf.pol.Get().adminNets, clientIP(r)) {
		http.Error(w, "403 Forbidden - 관리 콘솔 접근이 허용되지 않은 IP 입니다 / This IP is not allowed to access the admin console", http.StatusForbidden)
		return
	}
	// ② 상태를 바꾸는 요청은 사용자 정의 헤더 필수 (CSRF 방어: 다른 사이트의 폼·이미지 태그는 이 헤더를 붙일 수 없다)
	if strings.HasPrefix(r.URL.Path, "/api/") && r.Method != http.MethodGet && r.Method != http.MethodHead &&
		r.Header.Get("X-MyWAF") != "1" {
		fail(w, http.StatusForbidden, lerr("CSRF 보호: X-MyWAF 헤더가 필요합니다", "CSRF protection: the X-MyWAF header is required"))
		return
	}
	a.mux.ServeHTTP(w, r)
}

func userOf(r *http.Request) string {
	if u, ok := r.Context().Value(ctxKey{}).(string); ok {
		return u
	}
	return "-"
}

// auth 는 세션을 확인한다. allowMustChange 가 false 면 비밀번호 변경 전에는 막는다.
func (a *Admin) auth(allowMustChange bool, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(sessionCookie)
		if err != nil {
			fail(w, http.StatusUnauthorized, lerr("로그인이 필요합니다", "Login required"))
			return
		}
		a.mu.Lock()
		s := a.sessions[c.Value]
		var u *User
		if s != nil && time.Now().Before(s.exp) {
			s.exp = time.Now().Add(sessionTTL) // 활동 시 연장
			u = a.users[s.user]
		}
		a.mu.Unlock()
		if u == nil {
			fail(w, http.StatusUnauthorized, lerr("세션이 만료되었습니다. 다시 로그인하세요", "Your session has expired. Please log in again"))
			return
		}
		if u.MustChange && !allowMustChange {
			fail(w, http.StatusForbidden, "password_change_required")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, u.Username)))
	}
}

func respond(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// fail 은 오류 응답을 쓴다. m 은 문자열이나 error — LError 면 요청 언어에 맞는 메시지를 고른다.
func fail(w http.ResponseWriter, code int, m any) {
	respond(w, code, map[string]string{"error": localize(w, m)})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		fail(w, http.StatusBadRequest, lerr("요청 형식 오류: %v", "Invalid request: %v", err))
		return false
	}
	return true
}

// ---------- 인증 API ----------

func (a *Admin) health(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, map[string]any{"status": "ok", "version": Version})
}

func (a *Admin) login(w http.ResponseWriter, r *http.Request) {
	var in struct{ Username, Password string }
	if !decode(w, r, &in) {
		return
	}
	ip := clientIP(r)
	a.mu.Lock()
	f := a.fails[ip]
	if f != nil && f.n >= 5 && time.Now().Before(f.until) {
		a.mu.Unlock()
		fail(w, http.StatusTooManyRequests, lerr("로그인 실패가 5회를 넘었습니다. 5분 뒤에 다시 시도하세요", "Too many failed logins (5). Try again in 5 minutes"))
		return
	}
	u := a.users[in.Username]
	if u == nil || !u.check(in.Password) {
		if f == nil || time.Now().After(f.until) {
			f = &failRec{}
			a.fails[ip] = f
		}
		f.n++
		f.until = time.Now().Add(5 * time.Minute)
		a.mu.Unlock()
		a.logAudit(r, "login.fail", "사용자 "+truncate(in.Username, 40))
		fail(w, http.StatusUnauthorized, lerr("아이디 또는 비밀번호가 올바르지 않습니다", "Incorrect username or password"))
		return
	}
	delete(a.fails, ip)
	tok := randHex(32)
	a.sessions[tok] = &session{user: u.Username, exp: time.Now().Add(sessionTTL)}
	must := u.MustChange
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: tok, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, MaxAge: int(sessionTTL.Seconds())})
	r = r.WithContext(context.WithValue(r.Context(), ctxKey{}, u.Username))
	a.logAudit(r, "login", "로그인 성공")
	respond(w, 200, map[string]any{"username": u.Username, "must_change": must})
}

func (a *Admin) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		a.mu.Lock()
		delete(a.sessions, c.Value)
		a.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: "", Path: "/", MaxAge: -1})
	a.logAudit(r, "logout", "")
	respond(w, 200, map[string]bool{"ok": true})
}

func (a *Admin) me(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	u := a.users[userOf(r)]
	a.mu.Unlock()
	respond(w, 200, map[string]any{"username": u.Username, "must_change": u.MustChange})
}

func (a *Admin) password(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &in) {
		return
	}
	a.mu.Lock()
	u := a.users[userOf(r)]
	switch {
	case !u.check(in.Current):
		a.mu.Unlock()
		fail(w, http.StatusBadRequest, lerr("현재 비밀번호가 올바르지 않습니다", "Current password is incorrect"))
		return
	case len(in.New) < 8:
		a.mu.Unlock()
		fail(w, http.StatusBadRequest, lerr("새 비밀번호는 8자 이상이어야 합니다", "The new password must be at least 8 characters"))
		return
	case in.New == in.Current:
		a.mu.Unlock()
		fail(w, http.StatusBadRequest, lerr("새 비밀번호가 현재 비밀번호와 같습니다", "The new password is the same as the current one"))
		return
	}
	nu := newUser(u.Username, in.New, false)
	a.users[u.Username] = nu
	err := a.saveUsers()
	a.mu.Unlock()
	if err != nil {
		fail(w, 500, err)
		return
	}
	a.logAudit(r, "password.change", "비밀번호 변경")
	respond(w, 200, map[string]bool{"ok": true})
}

// ---------- 조회 API ----------

func (a *Admin) meta(w http.ResponseWriter, r *http.Request) {
	rules := a.waf.rules.List()
	enabled := 0
	for _, x := range rules {
		if x.Enabled && x.Mode != "off" {
			enabled++
		}
	}
	p := a.waf.pol.Get()
	respond(w, 200, map[string]any{
		"version": Version, "uptime_sec": int(time.Since(startTime).Seconds()),
		"admin_addr": a.adminAddr, "sites": a.sites.List(), "mode": p.Mode,
		"threshold": p.Threshold, "rules_total": len(rules), "rules_enabled": enabled,
		"events_in_memory": a.waf.ev.Len(), "user": userOf(r),
		"categories": validCategories, "targets": validTargets, "transforms": validTransforms,
		"operators": validOps, "modes": validModes, "severities": validSeverities,
	})
}

func (a *Admin) stats(w http.ResponseWriter, r *http.Request) {
	m, _ := strconv.Atoi(r.URL.Query().Get("range"))
	if m != 60 && m != 360 && m != 1440 {
		m = 60
	}
	respond(w, 200, a.waf.ev.Stats(m, r.URL.Query().Get("site")))
}

func (a *Admin) events(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	lim, _ := strconv.Atoi(q.Get("limit"))
	if lim <= 0 || lim > 1000 {
		lim = 200
	}
	rid, _ := strconv.Atoi(q.Get("rule"))
	respond(w, 200, a.waf.ev.Query(EventFilter{Site: q.Get("site"), IP: q.Get("ip"), Category: q.Get("category"),
		Action: q.Get("action"), Q: q.Get("q"), RuleID: rid, Limit: lim}))
}

func (a *Admin) event(w http.ResponseWriter, r *http.Request) {
	e := a.waf.ev.Get(r.PathValue("id"))
	if e == nil {
		fail(w, 404, lerr("이벤트를 찾을 수 없습니다 (메모리에 최근 20,000건만 보관)", "Event not found (only the latest 20,000 are kept in memory)"))
		return
	}
	respond(w, 200, e)
}

// stream 은 Server-Sent Events 로 새 이벤트를 실시간 전송한다.
func (a *Admin) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		fail(w, 500, lerr("스트리밍을 지원하지 않습니다", "Streaming is not supported"))
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	ch := a.waf.ev.Subscribe()
	defer a.waf.ev.Unsubscribe(ch)
	fmt.Fprint(w, ": connected\n\n")
	fl.Flush()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case b := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", b)
			fl.Flush()
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			fl.Flush()
		}
	}
}

// ---------- 룰 API ----------

func (a *Admin) rulesList(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, a.waf.rules.List())
}

func (a *Admin) ruleCreate(w http.ResponseWriter, r *http.Request) {
	var ru Rule
	if !decode(w, r, &ru) {
		return
	}
	if ru.ID == 0 {
		ru.ID = a.waf.rules.NextCustomID()
	}
	if err := a.waf.rules.Upsert(&ru, true); err != nil {
		fail(w, 400, err)
		return
	}
	a.logAudit(r, "rule.create", fmt.Sprintf("%d %s (%s, %s)", ru.ID, ru.Name, ru.Mode, onOff(ru.Enabled)))
	respond(w, 201, &ru)
}

func onOff(b bool) string {
	if b {
		return "사용"
	}
	return "중지"
}

func (a *Admin) ruleUpdate(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	old := a.waf.rules.Get(id)
	if old == nil {
		fail(w, 404, lerr("룰을 찾을 수 없습니다", "Rule not found"))
		return
	}
	var ru Rule
	if !decode(w, r, &ru) {
		return
	}
	ru.ID = id
	if err := a.waf.rules.Upsert(&ru, false); err != nil {
		fail(w, 400, err)
		return
	}
	var ch []string
	if old.Enabled != ru.Enabled {
		ch = append(ch, onOff(old.Enabled)+"→"+onOff(ru.Enabled))
	}
	if old.Mode != ru.Mode {
		ch = append(ch, "모드 "+old.Mode+"→"+ru.Mode)
	}
	if old.Score != ru.Score {
		ch = append(ch, fmt.Sprintf("점수 %d→%d", old.Score, ru.Score))
	}
	if old.Pattern != ru.Pattern {
		ch = append(ch, "패턴 변경")
	}
	if len(ch) == 0 {
		ch = append(ch, "속성 변경")
	}
	a.logAudit(r, "rule.update", fmt.Sprintf("%d %s: %s", id, ru.Name, strings.Join(ch, ", ")))
	respond(w, 200, &ru)
}

func (a *Admin) ruleDelete(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.Atoi(r.PathValue("id"))
	old := a.waf.rules.Get(id)
	if err := a.waf.rules.Delete(id); err != nil {
		fail(w, 404, err)
		return
	}
	a.logAudit(r, "rule.delete", fmt.Sprintf("%d %s", id, old.Name))
	respond(w, 200, map[string]bool{"ok": true})
}

// ruleTest 는 가상의 요청을 만들어 현재 룰로 검사한다 (실제 트래픽에는 영향 없음).
func (a *Admin) ruleTest(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Method  string `json:"method"`
		URI     string `json:"uri"`
		Headers string `json:"headers"`
		Body    string `json:"body"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Method == "" {
		in.Method = "GET"
	}
	if !strings.HasPrefix(in.URI, "/") {
		in.URI = "/" + in.URI
	}
	req, err := http.NewRequest(in.Method, "http://tester"+in.URI, strings.NewReader(in.Body))
	if err != nil {
		fail(w, 400, lerr("요청을 만들 수 없습니다: %v", "Cannot build the request: %v", err))
		return
	}
	req.RequestURI = in.URI
	for _, line := range strings.Split(in.Headers, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.TrimSpace(k) != "" {
			req.Header.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", "MyWAF-Tester")
	}
	p := a.waf.pol.Get()
	cp := *p
	if cp.Mode == "off" {
		cp.Mode = "detect"
	}
	d := Extract(req, []byte(in.Body))
	cur := Evaluate(d, a.waf.rules.List(), &cp)
	cp.Mode = "block"
	asBlock := Evaluate(d, a.waf.rules.List(), &cp)
	respond(w, 200, map[string]any{"current_mode": p.Mode, "threshold": p.Threshold,
		"current": cur, "if_block": asBlock})
}

// ---------- 정책 API ----------

func (a *Admin) policyGet(w http.ResponseWriter, r *http.Request) {
	respond(w, 200, a.waf.pol.Get())
}

func (a *Admin) policyPut(w http.ResponseWriter, r *http.Request) {
	var in Policy
	if !decode(w, r, &in) {
		return
	}
	me := clientIP(r)
	in.Backend = "" // 보호 대상은 /api/sites 에서 관리한다
	old, nw, err := a.waf.pol.Update(func(p *Policy) error {
		*p = in
		return nil
	})
	if err == nil && !ipIn(nw.adminNets, me) {
		// 자기 자신을 잠그는 실수 방지: 되돌린다
		_, _, _ = a.waf.pol.Update(func(p *Policy) error { *p = *old; return nil })
		err = lerr("현재 접속 IP(%s)가 관리 콘솔 허용 목록에 없어 저장하면 접속이 끊깁니다", "Your current IP (%s) is not in the console allow list; saving would lock you out", me)
	}
	if err != nil {
		fail(w, 400, err)
		return
	}
	var ch []string
	if old.Mode != nw.Mode {
		ch = append(ch, "모드 "+old.Mode+"→"+nw.Mode)
	}
	if old.Threshold != nw.Threshold {
		ch = append(ch, fmt.Sprintf("임계값 %d→%d", old.Threshold, nw.Threshold))
	}
	if old.RateLimit != nw.RateLimit {
		ch = append(ch, fmt.Sprintf("요청 제한 %v %d회/%d초", nw.RateLimit.Enabled, nw.RateLimit.Requests, nw.RateLimit.Window))
	}
	if !slices.Equal(old.BlockIPs, nw.BlockIPs) || !slices.Equal(old.AllowIPs, nw.AllowIPs) || !slices.Equal(old.AdminAllow, nw.AdminAllow) {
		ch = append(ch, "IP 목록 변경")
	}
	if old.BodyLimit != nw.BodyLimit {
		ch = append(ch, fmt.Sprintf("본문 한도 %d", nw.BodyLimit))
	}
	if len(ch) == 0 {
		ch = append(ch, "변경 없음")
	}
	a.logAudit(r, "policy.update", strings.Join(ch, ", "))
	respond(w, 200, nw)
}

func (a *Admin) ipblock(w http.ResponseWriter, r *http.Request) {
	var in struct {
		IP     string `json:"ip"`
		Action string `json:"action"` // add | remove
	}
	if !decode(w, r, &in) {
		return
	}
	in.IP = strings.TrimSpace(in.IP)
	if _, err := parseNets([]string{in.IP}); err != nil || in.IP == "" {
		fail(w, 400, lerr("올바른 IP 또는 CIDR 을 입력하세요", "Enter a valid IP address or CIDR"))
		return
	}
	if ipIn(a.waf.pol.Get().adminNets, in.IP) && in.Action == "add" && in.IP == clientIP(r) {
		fail(w, 400, lerr("현재 접속 중인 자신의 IP 는 차단할 수 없습니다", "You cannot block the IP you are connected from"))
		return
	}
	_, nw, err := a.waf.pol.Update(func(p *Policy) error {
		switch in.Action {
		case "add":
			if !slices.Contains(p.BlockIPs, in.IP) {
				p.BlockIPs = append(p.BlockIPs, in.IP)
			}
		case "remove":
			p.BlockIPs = slices.DeleteFunc(p.BlockIPs, func(s string) bool { return s == in.IP })
		default:
			return lerr("action 은 add 또는 remove", "action must be add or remove")
		}
		return nil
	})
	if err != nil {
		fail(w, 400, err)
		return
	}
	a.logAudit(r, "ip."+in.Action, in.IP)
	respond(w, 200, nw)
}

func (a *Admin) auditList(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	out := make([]AuditEntry, 0, 200)
	for i := len(a.audit) - 1; i >= 0 && len(out) < 200; i-- {
		out = append(out, a.audit[i])
	}
	a.mu.Unlock()
	respond(w, 200, out)
}

// ---------- 보호 대상 ----------

// siteView 는 보호 대상에 실행 상태와 최근 1시간 요청 집계를 붙인 것이다.
type siteView struct {
	SiteStatus
	SiteTally
}

func (a *Admin) sitesList(w http.ResponseWriter, r *http.Request) {
	tally := map[string]SiteTally{}
	for _, s := range a.waf.ev.Stats(60, "").Sites {
		tally[s.Key] = s.SiteTally
	}
	list := a.sites.List()
	out := make([]siteView, 0, len(list))
	for _, s := range list {
		out = append(out, siteView{SiteStatus: s, SiteTally: tally[s.ID]})
	}
	respond(w, 200, out)
}

func siteDesc(s *Site) string {
	return fmt.Sprintf("\"%s\" :%d → %s (모드 %s, %s)", s.Name, s.Port, s.Backend, s.Mode, onOff(s.Enabled))
}

func (a *Admin) siteCreate(w http.ResponseWriter, r *http.Request) {
	var in Site
	if !decode(w, r, &in) {
		return
	}
	s, err := a.sites.Create(in)
	if err != nil {
		fail(w, 400, err)
		return
	}
	a.logAudit(r, "site.create", siteDesc(s))
	respond(w, 200, s)
}

func (a *Admin) siteUpdate(w http.ResponseWriter, r *http.Request) {
	var in Site
	if !decode(w, r, &in) {
		return
	}
	old, s, err := a.sites.Update(r.PathValue("id"), in)
	if err != nil {
		fail(w, 400, err)
		return
	}
	a.logAudit(r, "site.update", siteDesc(old)+" ⇒ "+siteDesc(s))
	respond(w, 200, s)
}

func (a *Admin) siteDelete(w http.ResponseWriter, r *http.Request) {
	s, err := a.sites.Delete(r.PathValue("id"))
	if err != nil {
		fail(w, 400, err)
		return
	}
	a.logAudit(r, "site.delete", siteDesc(s))
	respond(w, 200, map[string]bool{"ok": true})
}

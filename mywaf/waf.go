package main

import (
	"bytes"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

func itoa(n int) string { return strconv.Itoa(n) }

// ---------- 요청 수 제한 (IP별 고정 윈도) ----------

type window struct {
	start   time.Time
	n       int
	flagged bool
}

type limiter struct {
	mu sync.Mutex
	m  map[string]*window
}

func newLimiter() *limiter {
	l := &limiter{m: map[string]*window{}}
	go func() {
		for range time.Tick(time.Minute) {
			l.mu.Lock()
			for ip, w := range l.m {
				if time.Since(w.start) > 10*time.Minute {
					delete(l.m, ip)
				}
			}
			l.mu.Unlock()
		}
	}()
	return l
}

// allow 는 허용 여부와, 이번 윈도에서 처음 초과했는지(first)를 돌려준다.
// 처음 초과만 이벤트로 남겨 폭주 시 로그가 넘치지 않게 한다.
func (l *limiter) allow(ip string, max int, d time.Duration) (ok, first bool) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	w := l.m[ip]
	if w == nil || now.Sub(w.start) >= d {
		w = &window{start: now}
		l.m[ip] = w
	}
	w.n++
	if w.n <= max {
		return true, false
	}
	if !w.flagged {
		w.flagged = true
		return false, true
	}
	return false, false
}

// ---------- WAF 프록시 ----------

type WAF struct {
	rules *RuleStore
	pol   *PolicyStore
	ev    *EventStore
	rl    *limiter
	// proxies 는 백엔드 주소별 리버스 프록시 캐시다 (보호 대상마다 백엔드가 다르다).
	proxies sync.Map
	// loopToken 은 이 프로세스가 백엔드로 보내는 요청에 붙이는 임의 값이다.
	// 같은 값을 단 요청이 다시 들어오면 백엔드 주소가 MyWAF 자신을 가리키는 것이다.
	loopToken string
	loopLog   atomic.Int64 // 마지막 루프 경고 시각 (로그 폭주 방지)
}

// loopHeader 는 프록시 루프 감지용 헤더 이름이다.
const loopHeader = "X-MyWAF-Loop"

func NewWAF(rules *RuleStore, pol *PolicyStore, ev *EventStore) *WAF {
	return &WAF{rules: rules, pol: pol, ev: ev, rl: newLimiter(), loopToken: randHex(16)}
}

// proxy 는 백엔드 주소로 가는 리버스 프록시를 돌려준다.
// 콘솔에서 보호 대상의 백엔드를 바꾸면 다음 요청부터 새 주소의 프록시를 쓴다.
func (w *WAF) proxy(backend string) *httputil.ReverseProxy {
	if v, ok := w.proxies.Load(backend); ok {
		return v.(*httputil.ReverseProxy)
	}
	u, _ := url.Parse(backend) // SiteManager.validate 에서 검증됨
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
			pr.Out.Header.Set(loopHeader, w.loopToken)
		},
		ErrorHandler: func(rw http.ResponseWriter, r *http.Request, err error) {
			log.Printf("백엔드 오류: %v", err)
			http.Error(rw, "502 Bad Gateway - 보호 대상 서버에 연결할 수 없습니다 / Cannot connect to the protected server", http.StatusBadGateway)
		},
	}
	v, _ := w.proxies.LoadOrStore(backend, rp)
	return v.(*httputil.ReverseProxy)
}

func (w *WAF) newEvent(r *http.Request, site *Site, ip string, p *Policy, body []byte, v Verdict) *Event {
	return &Event{
		ID: newID(), Time: time.Now(), Site: site.ID, SiteName: site.Name, ClientIP: ip, Method: r.Method, Host: r.Host,
		URI: truncate(r.RequestURI, 2048), UA: truncate(r.UserAgent(), 512),
		Action: v.Action, Score: v.Score, Mode: p.Mode, Category: primaryCategory(v.Matches),
		Matches: v.Matches, Body: truncate(string(body), 1024),
	}
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (s *statusWriter) WriteHeader(c int) {
	if s.status == 0 {
		s.status = c
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.status == 0 {
		s.status = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

// Serve 는 보호 대상 하나로 들어온 요청을 처리한다. 보호 대상마다 수신 포트가 다르고,
// 모드를 따로 정할 수 있다(inherit 이면 전체 정책의 모드).
func (w *WAF) Serve(rw http.ResponseWriter, r *http.Request, site *Site) {
	// 0) 프록시 루프: 내가 보낸 요청이 되돌아왔다 → 중계하지 않고 끊는다 (이벤트도 남기지 않음)
	if r.Header.Get(loopHeader) == w.loopToken {
		now := time.Now().Unix()
		if last := w.loopLog.Load(); now-last >= 10 && w.loopLog.CompareAndSwap(last, now) {
			log.Printf("프록시 루프 감지: 보호 대상 \"%s\" 의 주소 %s 가 MyWAF 자신을 가리킵니다", site.Name, site.Backend)
		}
		http.Error(rw, "508 Loop Detected - 보호 대상 주소가 MyWAF 자신을 가리킵니다. 관리 콘솔의 보호 대상 화면에서 주소를 확인하세요. / The target address points back to MyWAF itself. Check it on the Targets page of the admin console.", http.StatusLoopDetected)
		return
	}
	p := w.pol.Get()
	if site.Mode != "" && site.Mode != "inherit" {
		pp := *p // 이 보호 대상에만 다른 모드를 적용 (나머지 정책은 공통)
		pp.Mode = site.Mode
		p = &pp
	}
	ip := clientIP(r)
	px := w.proxy(site.Backend)

	// 1) 신뢰 IP: 검사 없이 통과
	if ipIn(p.allowNets, ip) {
		w.ev.Count(site.ID, "pass")
		px.ServeHTTP(rw, r)
		return
	}
	// 2) 차단 IP: 모드와 무관하게 차단
	if ipIn(p.blockNets, ip) {
		v := Verdict{Action: "blocked", Matches: []Match{{Name: "IP 차단 목록", Category: "ipblock",
			Severity: "high", Target: "REMOTE_ADDR", Value: ip, Mode: "block"}}}
		e := w.newEvent(r, site, ip, p, nil, v)
		e.Status = http.StatusForbidden
		w.ev.Add(e)
		blockPage(rw, e.Status, e.ID)
		return
	}
	// 3) 요청 수 제한
	if p.RateLimit.Enabled {
		ok, first := w.rl.allow(ip, p.RateLimit.Requests, time.Duration(p.RateLimit.Window)*time.Second)
		if !ok {
			m := Match{Name: fmt.Sprintf("요청 수 제한 초과 (%d회/%d초)", p.RateLimit.Requests, p.RateLimit.Window),
				Category: "ratelimit", Severity: "medium", Target: "REMOTE_ADDR", Value: ip, Mode: p.Mode}
			if p.Mode == "block" {
				id := ""
				if first {
					e := w.newEvent(r, site, ip, p, nil, Verdict{Action: "blocked", Matches: []Match{m}})
					e.Status = http.StatusTooManyRequests
					w.ev.Add(e)
					id = e.ID
				} else {
					w.ev.Count(site.ID, "blocked")
				}
				blockPage(rw, http.StatusTooManyRequests, id)
				return
			}
			if first {
				e := w.newEvent(r, site, ip, p, nil, Verdict{Action: "detected", Matches: []Match{m}})
				w.ev.Add(e)
			}
		}
	}
	// 4) 전체 모드 off: 검사 없이 통과
	if p.Mode == "off" {
		w.ev.Count(site.ID, "pass")
		px.ServeHTTP(rw, r)
		return
	}

	// 5) 본문 읽기 (한도까지만 검사하고, 백엔드에는 원본 그대로 전달)
	var body []byte
	over := false
	if r.Body != nil && r.Body != http.NoBody {
		read, err := io.ReadAll(io.LimitReader(r.Body, p.BodyLimit+1))
		if err != nil {
			http.Error(rw, "400 Bad Request", http.StatusBadRequest)
			return
		}
		body = read
		if int64(len(read)) > p.BodyLimit {
			over = true
			body = read[:p.BodyLimit]
		}
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(read), r.Body))
	}

	// 6) 파싱 → 정규화 → 매칭 → 점수 → 판정
	v := Evaluate(Extract(r, body), w.rules.List(), p)
	status := http.StatusForbidden
	if over {
		v.Matches = append(v.Matches, Match{Name: "요청 본문 크기 초과", Category: "protocol", Severity: "medium",
			Target: "BODY", Value: fmt.Sprintf("> %d bytes", p.BodyLimit), Mode: p.Mode})
		if p.Mode == "block" {
			v.Action, status = "blocked", http.StatusRequestEntityTooLarge
		} else if v.Action == "pass" {
			v.Action = "detected"
		}
	}

	switch v.Action {
	case "blocked":
		e := w.newEvent(r, site, ip, p, body, v)
		e.Status = status
		w.ev.Add(e)
		blockPage(rw, status, e.ID)
	case "detected":
		sw := &statusWriter{ResponseWriter: rw}
		px.ServeHTTP(sw, r)
		e := w.newEvent(r, site, ip, p, body, v)
		e.Status = sw.status
		w.ev.Add(e)
	default:
		w.ev.Count(site.ID, "pass")
		px.ServeHTTP(rw, r)
	}
}

// blockHTML 은 보호 대상 사이트의 방문자가 보는 페이지다. 방문자의 언어를 알 수 없으므로 두 언어를 함께 쓴다.
const blockHTML = `<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8"><title>%d 요청 차단 · Request blocked</title>
<style>body{font-family:system-ui,sans-serif;background:#0f1117;color:#e6e9ef;display:grid;place-items:center;height:100vh;margin:0}
.c{max-width:460px;padding:36px;border:1px solid #2a2f3b;border-radius:14px;background:#171a22}
h1{margin:0 0 8px;font-size:22px;color:#ff6b6b}h1 small{display:block;font-size:15px;font-weight:600;color:#e6e9ef;opacity:.8}p{color:#a3abba;line-height:1.6}p.en{font-size:13px;margin-top:-6px}code{background:#222734;padding:2px 8px;border-radius:6px;color:#fff}</style>
</head><body><div class="c"><h1>⛔ 요청이 차단되었습니다<small>Your request was blocked</small></h1>
<p>보안 정책에 따라 이 요청은 MyWAF 웹 방화벽에서 차단되었습니다 (HTTP %[2]d).</p>
<p class="en">This request was blocked by the MyWAF web application firewall under its security policy (HTTP %[2]d).</p>
<p>문의 시 이벤트 ID 를 알려 주세요. · Please quote this event ID if you contact us.<br><code>%[3]s</code></p><p style="font-size:12px">%[4]s</p></div></body></html>`

func blockPage(rw http.ResponseWriter, status int, id string) {
	if id == "" {
		id = "-"
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.Header().Set("Cache-Control", "no-store")
	rw.Header().Set("X-MyWAF-Event", id)
	rw.WriteHeader(status)
	fmt.Fprintf(rw, blockHTML, status, status, html.EscapeString(id), time.Now().Format("2006-01-02 15:04:05"))
}

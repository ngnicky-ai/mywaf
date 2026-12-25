package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// Site 는 보호 대상 하나다. MyWAF 가 Port 에서 요청을 받아 검사한 뒤 Backend 로 중계한다.
// 보호 대상마다 포트가 다르므로, 여러 웹 서버를 동시에 보호할 수 있다.
type Site struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Port    int    `json:"port"`    // MyWAF 가 받는 포트 (사용자는 이 포트로 접속)
	Backend string `json:"backend"` // 실제 웹 서버
	Mode    string `json:"mode"`    // inherit(전체 정책 따름) | off | detect | block
	Enabled bool   `json:"enabled"`
	Note    string `json:"note,omitempty"`
}

var validSiteModes = []string{"inherit", "off", "detect", "block"}

// SiteStatus 는 화면에 보여 줄 실행 상태를 붙인 보호 대상이다.
type SiteStatus struct {
	Site
	Listening bool   `json:"listening"`
	Error     string `json:"error,omitempty"`
}

// siteRun 은 실행 중인 보호 대상의 수신 서버다.
// 설정(cfg)은 원자적으로 바꾸므로 이름·백엔드·모드 변경은 재시작 없이 다음 요청부터 적용된다.
type siteRun struct {
	cfg  atomic.Pointer[Site]
	srv  *http.Server
	port int
}

type SiteManager struct {
	mu        sync.Mutex
	path      string
	sites     []*Site
	run       map[string]*siteRun
	errs      map[string]string
	waf       *WAF
	adminAddr string
}

// NewSiteManager 는 sites.json 을 읽는다. 파일이 없으면(1.0 에서 올라온 경우 포함)
// 기존 단일 백엔드를 기본 보호 대상 하나로 만든다.
func NewSiteManager(path string, waf *WAF, adminAddr, defaultListen, legacyBackend string) (*SiteManager, error) {
	m := &SiteManager{path: path, run: map[string]*siteRun{}, errs: map[string]string{}, waf: waf, adminAddr: adminAddr}
	err := readJSON(path, &m.sites)
	if err == nil {
		return m, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	port := 8090
	if _, p, err := net.SplitHostPort(defaultListen); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			port = n
		}
	}
	if legacyBackend == "" {
		legacyBackend = "http://127.0.0.1:8080"
	}
	m.sites = []*Site{{ID: "default", Name: "기본 사이트", Port: port, Backend: legacyBackend, Mode: "inherit", Enabled: true}}
	return m, m.save()
}

func (m *SiteManager) save() error { return writeJSON(m.path, m.sites) }

func portAddr(p int) string { return ":" + strconv.Itoa(p) }

// validate 는 값과 다른 보호 대상과의 충돌을 검사한다. 호출자가 mu 를 잡고 있어야 한다.
func (m *SiteManager) validate(s *Site) error {
	s.Name, s.Backend, s.Note = strings.TrimSpace(s.Name), strings.TrimSpace(s.Backend), strings.TrimSpace(s.Note)
	if s.Name == "" || utf8.RuneCountInString(s.Name) > 40 {
		return lerr("이름은 1~40자로 입력하세요", "Name must be 1–40 characters")
	}
	if utf8.RuneCountInString(s.Note) > 200 {
		return lerr("메모는 200자 이하로 입력하세요", "Note must be 200 characters or fewer")
	}
	if s.Mode == "" {
		s.Mode = "inherit"
	}
	if !slices.Contains(validSiteModes, s.Mode) {
		return lerr("모드는 inherit / off / detect / block 중 하나여야 합니다", "Mode must be one of inherit / off / detect / block")
	}
	// 1024 미만 포트는 root 권한이 필요하다 — 서비스는 권한 없는 전용 계정으로 실행된다.
	if s.Port < 1024 || s.Port > 65535 {
		return lerr("WAF 포트는 1024~65535 사이여야 합니다 (1024 미만은 관리자 권한이 필요)", "WAF port must be between 1024 and 65535 (ports below 1024 need root)")
	}
	if _, p, err := net.SplitHostPort(m.adminAddr); err == nil && p == strconv.Itoa(s.Port) {
		return lerr("포트 %d 는 관리 콘솔이 쓰고 있습니다", "Port %d is used by the admin console", s.Port)
	}
	self := []string{m.adminAddr, portAddr(s.Port)}
	for _, o := range m.sites {
		if o.ID == s.ID {
			continue
		}
		if o.Port == s.Port {
			return lerr("포트 %d 는 보호 대상 \"%s\" 가 쓰고 있습니다", "Port %d is already used by target \"%s\"", s.Port, o.Name)
		}
		self = append(self, portAddr(o.Port))
	}
	u, err := url.Parse(s.Backend)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return lerr("보호 대상 주소는 http(s)://호스트:포트 형식이어야 합니다", "Target address must look like http(s)://host:port")
	}
	return checkNotSelf(s.Backend, self...)
}

// start 는 포트를 먼저 열어 본 뒤(사용 중이면 바로 오류) 서버를 띄운다. 호출자가 mu 를 잡고 있어야 한다.
func (m *SiteManager) start(s *Site) error {
	ln, err := net.Listen("tcp", portAddr(s.Port))
	if err != nil {
		return lerr("포트 %d 를 열 수 없습니다 (다른 프로그램이 쓰고 있는지 확인): %v", "Cannot open port %d (check whether another program uses it): %v", s.Port, err)
	}
	sr := &siteRun{port: s.Port}
	c := *s
	sr.cfg.Store(&c)
	sr.srv = &http.Server{
		Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			m.waf.Serve(rw, r, sr.cfg.Load())
		}),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	id := s.ID
	go func() {
		if err := sr.srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			log.Printf("보호 대상 %s 수신 중단: %v", id, err)
			m.mu.Lock()
			m.errs[id] = err.Error()
			m.mu.Unlock()
		}
	}()
	m.run[s.ID] = sr
	delete(m.errs, s.ID)
	log.Printf("보호 대상 \"%s\" :%d → %s (모드 %s)", s.Name, s.Port, s.Backend, s.Mode)
	return nil
}

// stop 은 수신 서버를 닫는다. 처리 중인 요청은 최대 3초 기다린다. 호출자가 mu 를 잡고 있어야 한다.
func (m *SiteManager) stop(id string) {
	sr := m.run[id]
	if sr == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = sr.srv.Shutdown(ctx)
	delete(m.run, id)
}

// StartAll 은 사용 중인 보호 대상을 모두 띄운다. 하나가 실패해도 나머지는 계속한다.
func (m *SiteManager) StartAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, s := range m.sites {
		if !s.Enabled {
			continue
		}
		if err := m.start(s); err != nil {
			m.errs[s.ID] = err.Error()
			log.Printf("보호 대상 \"%s\" 시작 실패: %v", s.Name, err)
		}
	}
}

func (m *SiteManager) ShutdownAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id := range m.run {
		m.stop(id)
	}
}

func (m *SiteManager) List() []SiteStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SiteStatus, 0, len(m.sites))
	for _, s := range m.sites {
		_, on := m.run[s.ID]
		out = append(out, SiteStatus{Site: *s, Listening: on && m.errs[s.ID] == "", Error: m.errs[s.ID]})
	}
	return out
}

func (m *SiteManager) find(id string) int {
	return slices.IndexFunc(m.sites, func(s *Site) bool { return s.ID == id })
}

// Create 는 보호 대상을 추가하고, 사용 상태면 바로 포트를 연다.
func (m *SiteManager) Create(in Site) (*Site, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.sites) >= 50 {
		return nil, lerr("보호 대상은 50개까지 등록할 수 있습니다", "You can register up to 50 targets")
	}
	s := in
	s.ID = "s" + randHex(4)
	if err := m.validate(&s); err != nil {
		return nil, err
	}
	if s.Enabled {
		if err := m.start(&s); err != nil {
			return nil, err
		}
	}
	m.sites = append(m.sites, &s)
	if err := m.save(); err != nil {
		m.stop(s.ID)
		m.sites = m.sites[:len(m.sites)-1]
		return nil, err
	}
	return &s, nil
}

// Update 는 보호 대상을 바꾼다. 포트나 사용 여부가 바뀔 때만 수신 서버를 다시 띄우고,
// 새 포트를 열지 못하면 이전 상태로 되돌린다.
func (m *SiteManager) Update(id string, in Site) (old, updated *Site, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(id)
	if i < 0 {
		return nil, nil, lerr("보호 대상을 찾을 수 없습니다", "Target not found")
	}
	prev := *m.sites[i]
	s := in
	s.ID = id
	if err := m.validate(&s); err != nil {
		return nil, nil, err
	}
	if prev.Port != s.Port || prev.Enabled != s.Enabled {
		_, wasRunning := m.run[id]
		m.stop(id)
		if s.Enabled {
			if err := m.start(&s); err != nil {
				if wasRunning {
					_ = m.start(&prev)
				}
				return nil, nil, err
			}
		}
		if !s.Enabled {
			delete(m.errs, id)
		}
	} else if sr := m.run[id]; sr != nil {
		c := s
		sr.cfg.Store(&c)
	}
	m.sites[i] = &s
	if err := m.save(); err != nil {
		return nil, nil, err
	}
	return &prev, &s, nil
}

func (m *SiteManager) Delete(id string) (*Site, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	i := m.find(id)
	if i < 0 {
		return nil, lerr("보호 대상을 찾을 수 없습니다", "Target not found")
	}
	s := m.sites[i]
	m.stop(id)
	delete(m.errs, id)
	m.sites = slices.Delete(m.sites, i, i+1)
	return s, m.save()
}

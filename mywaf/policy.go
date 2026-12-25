package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type RateLimit struct {
	Enabled  bool `json:"enabled"`
	Requests int  `json:"requests"`
	Window   int  `json:"window_sec"`
}

// Policy 는 WAF 전체 동작 정책이다.
type Policy struct {
	Mode       string    `json:"mode"`              // off | detect | block
	Threshold  int       `json:"threshold"`         // 차단 임계 점수
	Backend    string    `json:"backend,omitempty"` // 1.0 의 단일 보호 대상 (지금은 sites.json 으로 옮겨 감)
	BodyLimit  int64     `json:"body_limit"`        // 검사할 최대 본문 크기(byte)
	RateLimit  RateLimit `json:"rate_limit"`
	AllowIPs   []string  `json:"allow_ips"`   // 검사 제외(신뢰) IP
	BlockIPs   []string  `json:"block_ips"`   // 무조건 차단 IP
	AdminAllow []string  `json:"admin_allow"` // 관리 콘솔 접속 허용 IP

	allowNets []*net.IPNet
	blockNets []*net.IPNet
	adminNets []*net.IPNet
}

func defaultPolicy() *Policy {
	return &Policy{
		Mode:       "detect",
		Threshold:  5,
		BodyLimit:  1 << 20,
		RateLimit:  RateLimit{Enabled: false, Requests: 100, Window: 10},
		AllowIPs:   []string{},
		BlockIPs:   []string{},
		AdminAllow: []string{"127.0.0.1", "192.168.16.1"}, // 서버 자신 + 분석가 PC
	}
}

func parseNets(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if !strings.Contains(s, "/") {
			if strings.Contains(s, ":") {
				s += "/128"
			} else {
				s += "/32"
			}
		}
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return nil, lerr("잘못된 IP/CIDR: %s", "Invalid IP/CIDR: %s", s)
		}
		out = append(out, n)
	}
	return out, nil
}

func ipIn(nets []*net.IPNet, ip string) bool {
	p := net.ParseIP(ip)
	if p == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

func cleanList(l []string) []string {
	out := []string{}
	for _, s := range l {
		if s = strings.TrimSpace(s); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	return out
}

// Validate 는 값을 검사하고 내부 네트워크 목록을 계산한다.
func (p *Policy) Validate() error {
	switch p.Mode {
	case "off", "detect", "block":
	default:
		return lerr("mode 는 off / detect / block 중 하나여야 합니다", "mode must be one of off / detect / block")
	}
	if p.Threshold < 1 || p.Threshold > 1000 {
		return lerr("임계 점수는 1~1000 사이여야 합니다", "Threshold must be between 1 and 1000")
	}
	if p.BodyLimit < 1024 || p.BodyLimit > 100<<20 {
		return lerr("본문 검사 한도는 1KB~100MB 사이여야 합니다", "Body inspection limit must be between 1 KB and 100 MB")
	}
	if p.RateLimit.Requests < 1 || p.RateLimit.Window < 1 {
		return lerr("요청 수 제한 값은 1 이상이어야 합니다", "Rate limit values must be 1 or more")
	}
	p.AllowIPs, p.BlockIPs, p.AdminAllow = cleanList(p.AllowIPs), cleanList(p.BlockIPs), cleanList(p.AdminAllow)
	var err error
	if p.allowNets, err = parseNets(p.AllowIPs); err != nil {
		return err
	}
	if p.blockNets, err = parseNets(p.BlockIPs); err != nil {
		return err
	}
	if p.adminNets, err = parseNets(p.AdminAllow); err != nil {
		return err
	}
	if len(p.adminNets) == 0 {
		return lerr("관리 콘솔 허용 IP 가 비어 있으면 아무도 접속할 수 없습니다", "If the console allow list is empty, nobody can connect")
	}
	return nil
}

// PolicyStore 는 정책을 파일에 저장하고, 요청 처리 중에는 잠금 없이 읽게 한다.
type PolicyStore struct {
	mu   sync.Mutex
	path string
	cur  atomic.Pointer[Policy]
}

func NewPolicyStore(path string) (*PolicyStore, error) {
	s := &PolicyStore{path: path}
	p := defaultPolicy()
	if err := readJSON(path, p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("policy.json 읽기 실패: %w", err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	s.cur.Store(p)
	return s, writeJSON(path, p)
}

func (s *PolicyStore) Get() *Policy { return s.cur.Load() }

// Update 는 현재 정책의 복사본을 fn 으로 수정한 뒤 검증·저장·교체한다.
func (s *PolicyStore) Update(fn func(p *Policy) error) (old, updated *Policy, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old = s.cur.Load()
	cp := *old
	cp.AllowIPs = slices.Clone(old.AllowIPs)
	cp.BlockIPs = slices.Clone(old.BlockIPs)
	cp.AdminAllow = slices.Clone(old.AdminAllow)
	if err = fn(&cp); err != nil {
		return
	}
	if err = cp.Validate(); err != nil {
		return
	}
	if err = writeJSON(s.path, &cp); err != nil {
		return
	}
	s.cur.Store(&cp)
	return old, &cp, nil
}

// checkNotSelf 는 백엔드 주소가 MyWAF 자신의 프록시·콘솔 포트를 가리키는지 검사한다.
// 그렇게 저장하면 요청이 자기 자신에게 무한히 되돌아가며(프록시 루프) 연결과 이벤트가 폭주한다.
// 호스트 이름은 2초 안에 풀리는 경우만 검사하고, 못 잡은 경우는 실행 중 루프 감지(waf.go)가 막는다.
func checkNotSelf(backend string, selfAddrs ...string) error {
	u, err := url.Parse(backend)
	if err != nil || u.Host == "" {
		return nil // 형식 오류는 Validate 가 알려 준다
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	var selfPort string
	for _, a := range selfAddrs {
		if _, p, err := net.SplitHostPort(a); err == nil && p == port {
			selfPort = a
		}
	}
	if selfPort == "" {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, u.Hostname())
	if err != nil {
		return nil
	}
	local := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok {
				local[n.IP.String()] = true
			}
		}
	}
	for _, ip := range ips {
		if ip.IP.IsLoopback() || ip.IP.IsUnspecified() || local[ip.IP.String()] {
			return lerr("보호 대상 %s 는 MyWAF 자신(%s)입니다. 요청이 자기 자신에게 무한히 되돌아가므로 실제 웹 서버 주소(예: http://127.0.0.1:8080)를 입력하세요", "Target %s is MyWAF itself (%s). Requests would loop back forever; enter the real web server address (e.g. http://127.0.0.1:8080)", backend, selfPort)
		}
	}
	return nil
}

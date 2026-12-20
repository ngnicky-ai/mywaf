package main

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Event 는 탐지 또는 차단된 요청 한 건의 기록이다.
type Event struct {
	ID       string    `json:"id"`
	Time     time.Time `json:"time"`
	ClientIP string    `json:"client_ip"`
	Method   string    `json:"method"`
	Host     string    `json:"host"`
	URI      string    `json:"uri"`
	UA       string    `json:"ua"`
	Action   string    `json:"action"` // detected | blocked
	Status   int       `json:"status"` // 클라이언트가 받은 응답 코드
	Score    int       `json:"score"`
	Mode     string    `json:"mode"` // 당시 전체 모드
	Category string    `json:"category"`
	Matches  []Match   `json:"matches"`
	Body     string    `json:"body,omitempty"`
}

// Bucket 은 1분 단위 요청 집계다 (정상 요청 포함).
type Bucket struct {
	T        int64 `json:"t"` // unix minute
	Total    int64 `json:"total"`
	Detected int64 `json:"detected"`
	Blocked  int64 `json:"blocked"`
}

const (
	ringCap     = 20000    // 메모리에 유지할 최근 이벤트 수
	rotateBytes = 50 << 20 // events.jsonl 회전 크기
	bucketKeep  = 48 * 60  // 분 버킷 보관(48시간)
)

type EventStore struct {
	mu      sync.RWMutex
	dir     string
	events  []*Event
	buckets map[int64]*Bucket
	f       *os.File
	writes  int

	subMu sync.Mutex
	subs  map[chan []byte]struct{}
	stop  chan struct{}
}

func NewEventStore(dir string) (*EventStore, error) {
	s := &EventStore{dir: dir, buckets: map[int64]*Bucket{}, subs: map[chan []byte]struct{}{}, stop: make(chan struct{})}
	s.rotateIfLarge()
	s.loadEvents()
	s.loadBuckets()
	if err := s.openFile(); err != nil {
		return nil, err
	}
	go s.loop()
	return s, nil
}

func (s *EventStore) path() string { return filepath.Join(s.dir, "events.jsonl") }

func (s *EventStore) openFile() error {
	f, err := os.OpenFile(s.path(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	s.f = f
	return nil
}

func (s *EventStore) rotateIfLarge() {
	if st, err := os.Stat(s.path()); err == nil && st.Size() > rotateBytes {
		if s.f != nil {
			s.f.Close()
			s.f = nil
		}
		_ = os.Rename(s.path(), s.path()+".1")
		log.Printf("events.jsonl 회전 (%d bytes)", st.Size())
	}
}

func (s *EventStore) loadEvents() {
	f, err := os.Open(s.path())
	if err != nil {
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var e Event
		if json.Unmarshal(sc.Bytes(), &e) == nil {
			s.events = append(s.events, &e)
			if len(s.events) > ringCap*2 {
				s.events = slices.Clone(s.events[len(s.events)-ringCap:])
			}
		}
	}
	if len(s.events) > ringCap {
		s.events = slices.Clone(s.events[len(s.events)-ringCap:])
	}
	log.Printf("이벤트 %d건 불러옴", len(s.events))
}

func (s *EventStore) loadBuckets() {
	var list []Bucket
	if readJSON(filepath.Join(s.dir, "stats.json"), &list) == nil {
		for i := range list {
			b := list[i]
			s.buckets[b.T] = &b
		}
	}
}

func (s *EventStore) saveBuckets() {
	s.mu.Lock()
	min := time.Now().Unix()/60 - bucketKeep
	list := make([]Bucket, 0, len(s.buckets))
	for t, b := range s.buckets {
		if t < min {
			delete(s.buckets, t)
			continue
		}
		list = append(list, *b)
	}
	s.mu.Unlock()
	slices.SortFunc(list, func(a, b Bucket) int { return int(a.T - b.T) })
	if err := writeJSON(filepath.Join(s.dir, "stats.json"), list); err != nil {
		log.Printf("stats.json 저장 실패: %v", err)
	}
}

func (s *EventStore) loop() {
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			s.saveBuckets()
		case <-s.stop:
			return
		}
	}
}

func (s *EventStore) bucket(t time.Time) *Bucket {
	m := t.Unix() / 60
	b := s.buckets[m]
	if b == nil {
		b = &Bucket{T: m}
		s.buckets[m] = b
	}
	return b
}

// Count 는 기록하지 않는 요청(정상 통과 등)을 집계만 한다.
func (s *EventStore) Count(action string) {
	s.mu.Lock()
	b := s.bucket(time.Now())
	b.Total++
	switch action {
	case "blocked":
		b.Blocked++
	case "detected":
		b.Detected++
	}
	s.mu.Unlock()
}

// Add 는 이벤트를 파일·메모리에 저장하고 실시간 구독자에게 보낸다.
func (s *EventStore) Add(e *Event) {
	line, _ := json.Marshal(e)
	s.mu.Lock()
	s.events = append(s.events, e)
	if len(s.events) > ringCap*2 {
		s.events = slices.Clone(s.events[len(s.events)-ringCap:])
	}
	b := s.bucket(e.Time)
	b.Total++
	if e.Action == "blocked" {
		b.Blocked++
	} else {
		b.Detected++
	}
	if s.f != nil {
		_, _ = s.f.Write(append(line, '\n'))
	}
	s.writes++
	if s.writes%5000 == 0 {
		s.rotateIfLarge()
		if s.f == nil {
			_ = s.openFile()
		}
	}
	s.mu.Unlock()

	s.subMu.Lock()
	for ch := range s.subs {
		select {
		case ch <- line:
		default: // 느린 구독자는 건너뛴다
		}
	}
	s.subMu.Unlock()
}

func (s *EventStore) Subscribe() chan []byte {
	ch := make(chan []byte, 64)
	s.subMu.Lock()
	s.subs[ch] = struct{}{}
	s.subMu.Unlock()
	return ch
}

func (s *EventStore) Unsubscribe(ch chan []byte) {
	s.subMu.Lock()
	delete(s.subs, ch)
	s.subMu.Unlock()
}

type EventFilter struct {
	IP, Category, Action, Q string
	RuleID                  int
	Limit                   int
}

func (f EventFilter) ok(e *Event) bool {
	if f.IP != "" && e.ClientIP != f.IP {
		return false
	}
	if f.Category != "" && e.Category != f.Category {
		return false
	}
	if f.Action != "" && e.Action != f.Action {
		return false
	}
	if f.RuleID != 0 && !slices.ContainsFunc(e.Matches, func(m Match) bool { return m.RuleID == f.RuleID }) {
		return false
	}
	if f.Q != "" {
		q := strings.ToLower(f.Q)
		hay := strings.ToLower(e.URI + " " + e.UA + " " + e.ClientIP)
		if !strings.Contains(hay, q) && !slices.ContainsFunc(e.Matches, func(m Match) bool {
			return strings.Contains(strings.ToLower(m.Name+" "+m.Value), q)
		}) {
			return false
		}
	}
	return true
}

// Query 는 최신순으로 조건에 맞는 이벤트를 돌려준다.
func (s *EventStore) Query(f EventFilter) []*Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := []*Event{}
	for i := len(s.events) - 1; i >= 0 && len(out) < f.Limit; i-- {
		if f.ok(s.events[i]) {
			out = append(out, s.events[i])
		}
	}
	return out
}

func (s *EventStore) Get(id string) *Event {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for i := len(s.events) - 1; i >= 0; i-- {
		if s.events[i].ID == id {
			return s.events[i]
		}
	}
	return nil
}

func (s *EventStore) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.events)
}

// ---------- 대시보드 통계 ----------

type Point struct {
	T        int64 `json:"t"`
	Total    int64 `json:"total"`
	Detected int64 `json:"detected"`
	Blocked  int64 `json:"blocked"`
}

type Count struct {
	Key     string `json:"key"`
	Label   string `json:"label,omitempty"`
	Count   int    `json:"count"`
	Blocked int    `json:"blocked"`
}

type Stats struct {
	Range      int     `json:"range"`
	Step       int     `json:"step"`
	Total      int64   `json:"total"`
	Detected   int64   `json:"detected"`
	Blocked    int64   `json:"blocked"`
	Timeline   []Point `json:"timeline"`
	Categories []Count `json:"categories"`
	TopIPs     []Count `json:"top_ips"`
	TopURIs    []Count `json:"top_uris"`
	TopRules   []Count `json:"top_rules"`
}

func topN(m map[string]*Count, n int) []Count {
	out := make([]Count, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	slices.SortFunc(out, func(a, b Count) int {
		if a.Count != b.Count {
			return b.Count - a.Count
		}
		return strings.Compare(a.Key, b.Key)
	})
	if len(out) > n {
		out = out[:n]
	}
	return out
}

func (s *EventStore) Stats(minutes int) Stats {
	step := 1
	switch {
	case minutes > 360:
		step = 15
	case minutes > 60:
		step = 5
	}
	st := Stats{Range: minutes, Step: step, Timeline: []Point{}}
	now := time.Now()
	nowM := now.Unix() / 60
	startM := nowM - int64(minutes) + 1
	startM -= startM % int64(step)

	s.mu.RLock()
	defer s.mu.RUnlock()
	for m := startM; m <= nowM; m += int64(step) {
		p := Point{T: m * 60}
		for k := m; k < m+int64(step); k++ {
			if b := s.buckets[k]; b != nil {
				p.Total += b.Total
				p.Detected += b.Detected
				p.Blocked += b.Blocked
			}
		}
		st.Total += p.Total
		st.Detected += p.Detected
		st.Blocked += p.Blocked
		st.Timeline = append(st.Timeline, p)
	}

	since := time.Unix(startM*60, 0)
	cats, ips, uris, rules := map[string]*Count{}, map[string]*Count{}, map[string]*Count{}, map[string]*Count{}
	inc := func(m map[string]*Count, key, label string, blocked bool) {
		c := m[key]
		if c == nil {
			c = &Count{Key: key, Label: label}
			m[key] = c
		}
		c.Count++
		if blocked {
			c.Blocked++
		}
	}
	for i := len(s.events) - 1; i >= 0; i-- {
		e := s.events[i]
		if e.Time.Before(since) {
			break
		}
		bl := e.Action == "blocked"
		inc(cats, e.Category, "", bl)
		inc(ips, e.ClientIP, "", bl)
		p, _, _ := strings.Cut(e.URI, "?")
		inc(uris, truncate(p, 120), "", bl)
		for _, m := range e.Matches {
			key := "IP"
			if m.RuleID != 0 {
				key = itoa(m.RuleID)
			}
			inc(rules, key, m.Name, bl)
		}
	}
	st.Categories = topN(cats, 20)
	st.TopIPs = topN(ips, 10)
	st.TopURIs = topN(uris, 10)
	st.TopRules = topN(rules, 10)
	return st
}

func (s *EventStore) Close() {
	close(s.stop)
	s.saveBuckets()
	s.mu.Lock()
	if s.f != nil {
		s.f.Close()
	}
	s.mu.Unlock()
}

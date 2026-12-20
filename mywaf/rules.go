package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// Rule 은 탐지 룰 하나다. 웹 콘솔에서 추가·수정하며 rules.json 에 저장된다.
type Rule struct {
	ID          int      `json:"id"`
	Name        string   `json:"name"`
	Category    string   `json:"category"`
	Targets     []string `json:"targets"`
	Transforms  []string `json:"transforms"`
	Operator    string   `json:"operator"`
	Pattern     string   `json:"pattern"`
	Score       int      `json:"score"`
	Severity    string   `json:"severity"`
	Mode        string   `json:"mode"` // inherit | detect | block | off
	Enabled     bool     `json:"enabled"`
	Description string   `json:"description,omitempty"`

	re    *regexp.Regexp
	words []string
	num   int
}

var (
	validTargets = []string{"METHOD", "URI", "PATH", "QUERY", "ARGS", "ARGS_NAMES", "HEADERS",
		"UA", "COOKIES", "BODY", "FILES", "FILES_CONTENT"}
	validTransforms = []string{"urldecode", "htmldecode", "remove_nulls", "remove_comments",
		"compress_ws", "remove_ws", "lowercase", "normalize_path"}
	validOps        = []string{"regex", "contains", "pm", "notpm", "length_gt", "eq"}
	validModes      = []string{"inherit", "detect", "block", "off"}
	validSeverities = []string{"critical", "high", "medium", "low", "info"}
	validCategories = []string{"sqli", "xss", "lfi", "rce", "rfi", "ssrf", "php", "upload",
		"scanner", "protocol", "custom"}
)

// Compile 은 룰을 검증하고 패턴을 미리 컴파일한다.
// Go 의 regexp(RE2)는 처리 시간이 입력 길이에 비례하므로 ReDoS 가 일어나지 않는다.
func (r *Rule) Compile() error {
	r.Name = strings.TrimSpace(r.Name)
	switch {
	case r.ID <= 0:
		return errors.New("룰 ID 는 1 이상이어야 합니다")
	case r.Name == "":
		return errors.New("룰 이름이 비어 있습니다")
	case len(r.Pattern) > 4096:
		return errors.New("패턴은 4096자를 넘을 수 없습니다")
	case r.Score < 0 || r.Score > 100:
		return errors.New("점수는 0~100 사이여야 합니다")
	case len(r.Targets) == 0:
		return errors.New("검사 대상을 하나 이상 선택하세요")
	}
	if !slices.Contains(validCategories, r.Category) {
		return fmt.Errorf("알 수 없는 유형: %s", r.Category)
	}
	if !slices.Contains(validOps, r.Operator) {
		return fmt.Errorf("알 수 없는 연산자: %s", r.Operator)
	}
	if !slices.Contains(validModes, r.Mode) {
		return fmt.Errorf("알 수 없는 모드: %s", r.Mode)
	}
	if !slices.Contains(validSeverities, r.Severity) {
		return fmt.Errorf("알 수 없는 심각도: %s", r.Severity)
	}
	for _, t := range r.Targets {
		if !slices.Contains(validTargets, t) {
			return fmt.Errorf("알 수 없는 검사 대상: %s", t)
		}
	}
	for _, t := range r.Transforms {
		if !slices.Contains(validTransforms, t) {
			return fmt.Errorf("알 수 없는 변환: %s", t)
		}
	}
	if r.Transforms == nil {
		r.Transforms = []string{}
	}
	switch r.Operator {
	case "regex":
		re, err := regexp.Compile("(?s)" + r.Pattern)
		if err != nil {
			return fmt.Errorf("정규식 오류: %v", err)
		}
		r.re = re
	case "contains", "eq":
		if r.Pattern == "" && r.Operator == "contains" {
			return errors.New("패턴이 비어 있습니다")
		}
	case "pm", "notpm":
		r.words = strings.Fields(r.Pattern)
		if len(r.words) == 0 {
			return errors.New("단어 목록이 비어 있습니다 (공백으로 구분)")
		}
	case "length_gt":
		n, err := strconv.Atoi(strings.TrimSpace(r.Pattern))
		if err != nil || n < 0 {
			return errors.New("length_gt 의 패턴은 숫자여야 합니다")
		}
		r.num = n
	}
	return nil
}

// match 는 변환이 끝난 값 v 를 검사하고, 걸린 부분 문자열을 돌려준다.
func (r *Rule) match(v string) (bool, string) {
	switch r.Operator {
	case "regex":
		loc := r.re.FindStringIndex(v)
		if loc == nil {
			return false, ""
		}
		return true, v[loc[0]:loc[1]]
	case "contains":
		if strings.Contains(v, r.Pattern) {
			return true, r.Pattern
		}
	case "pm":
		for _, w := range r.words {
			if strings.Contains(v, w) {
				return true, w
			}
		}
	case "notpm":
		for _, w := range r.words {
			if v == w {
				return false, ""
			}
		}
		return true, v
	case "length_gt":
		if len(v) > r.num {
			return true, fmt.Sprintf("길이 %d > %d", len(v), r.num)
		}
	case "eq":
		if v == r.Pattern {
			return true, v
		}
	}
	return false, ""
}

// RuleStore 는 룰 목록을 관리한다. 변경 시 새 슬라이스로 통째로 교체하므로
// 요청 처리 쪽은 잠금 없이 읽고, 재시작 없이 즉시 반영된다(핫 리로드).
type RuleStore struct {
	mu   sync.Mutex
	path string
	cur  atomic.Pointer[[]*Rule]
}

func NewRuleStore(path string, defaults []byte) (*RuleStore, error) {
	s := &RuleStore{path: path}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		raw = defaults
		log.Printf("rules.json 이 없어 기본 룰셋으로 생성합니다")
	} else if err != nil {
		return nil, err
	}
	var list []*Rule
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("룰 파일 해석 실패: %w", err)
	}
	ok := make([]*Rule, 0, len(list))
	seen := map[int]bool{}
	for _, r := range list {
		if err := r.Compile(); err != nil {
			log.Printf("룰 %d 건너뜀: %v", r.ID, err)
			continue
		}
		if seen[r.ID] {
			log.Printf("룰 %d 중복, 건너뜀", r.ID)
			continue
		}
		seen[r.ID] = true
		ok = append(ok, r)
	}
	slices.SortFunc(ok, func(a, b *Rule) int { return a.ID - b.ID })
	s.cur.Store(&ok)
	return s, writeJSON(path, ok)
}

func (s *RuleStore) List() []*Rule { return *s.cur.Load() }

func (s *RuleStore) Get(id int) *Rule {
	for _, r := range s.List() {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// Upsert 는 룰을 추가(isNew)하거나 교체한다.
func (s *RuleStore) Upsert(r *Rule, isNew bool) error {
	if err := r.Compile(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.List()
	next := make([]*Rule, 0, len(cur)+1)
	found := false
	for _, x := range cur {
		if x.ID == r.ID {
			found = true
			next = append(next, r)
		} else {
			next = append(next, x)
		}
	}
	if isNew && found {
		return fmt.Errorf("룰 ID %d 는 이미 있습니다", r.ID)
	}
	if !isNew && !found {
		return fmt.Errorf("룰 ID %d 를 찾을 수 없습니다", r.ID)
	}
	if !found {
		next = append(next, r)
	}
	slices.SortFunc(next, func(a, b *Rule) int { return a.ID - b.ID })
	if err := writeJSON(s.path, next); err != nil {
		return err
	}
	s.cur.Store(&next)
	return nil
}

func (s *RuleStore) Delete(id int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.List()
	next := make([]*Rule, 0, len(cur))
	for _, x := range cur {
		if x.ID != id {
			next = append(next, x)
		}
	}
	if len(next) == len(cur) {
		return fmt.Errorf("룰 ID %d 를 찾을 수 없습니다", id)
	}
	if err := writeJSON(s.path, next); err != nil {
		return err
	}
	s.cur.Store(&next)
	return nil
}

// NextCustomID 는 사용자 정의 룰용 ID(109001~)를 정한다.
func (s *RuleStore) NextCustomID() int {
	next := 109001
	for _, r := range s.List() {
		if r.ID >= 109001 && r.ID < 110000 && r.ID >= next {
			next = r.ID + 1
		}
	}
	return next
}

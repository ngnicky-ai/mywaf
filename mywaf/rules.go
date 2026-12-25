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
	// 영어 콘솔에서 보여 줄 이름·설명 (비어 있으면 한국어를 그대로 보여 준다)
	NameEN        string `json:"name_en,omitempty"`
	DescriptionEN string `json:"description_en,omitempty"`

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
	r.Name, r.NameEN = strings.TrimSpace(r.Name), strings.TrimSpace(r.NameEN)
	if len(r.NameEN) > 200 || len(r.DescriptionEN) > 500 || len(r.Description) > 500 {
		return lerr("이름·설명이 너무 깁니다", "Name or description is too long")
	}
	switch {
	case r.ID <= 0:
		return lerr("룰 ID 는 1 이상이어야 합니다", "Rule ID must be 1 or more")
	case r.Name == "":
		return lerr("룰 이름이 비어 있습니다", "Rule name is empty")
	case len(r.Pattern) > 4096:
		return lerr("패턴은 4096자를 넘을 수 없습니다", "Pattern cannot exceed 4096 characters")
	case r.Score < 0 || r.Score > 100:
		return lerr("점수는 0~100 사이여야 합니다", "Score must be between 0 and 100")
	case len(r.Targets) == 0:
		return lerr("검사 대상을 하나 이상 선택하세요", "Select at least one target")
	}
	if !slices.Contains(validCategories, r.Category) {
		return lerr("알 수 없는 유형: %s", "Unknown category: %s", r.Category)
	}
	if !slices.Contains(validOps, r.Operator) {
		return lerr("알 수 없는 연산자: %s", "Unknown operator: %s", r.Operator)
	}
	if !slices.Contains(validModes, r.Mode) {
		return lerr("알 수 없는 모드: %s", "Unknown mode: %s", r.Mode)
	}
	if !slices.Contains(validSeverities, r.Severity) {
		return lerr("알 수 없는 심각도: %s", "Unknown severity: %s", r.Severity)
	}
	for _, t := range r.Targets {
		if !slices.Contains(validTargets, t) {
			return lerr("알 수 없는 검사 대상: %s", "Unknown target: %s", t)
		}
	}
	for _, t := range r.Transforms {
		if !slices.Contains(validTransforms, t) {
			return lerr("알 수 없는 변환: %s", "Unknown transform: %s", t)
		}
	}
	if r.Transforms == nil {
		r.Transforms = []string{}
	}
	switch r.Operator {
	case "regex":
		re, err := regexp.Compile("(?s)" + r.Pattern)
		if err != nil {
			return lerr("정규식 오류: %v", "Regex error: %v", err)
		}
		r.re = re
	case "contains", "eq":
		if r.Pattern == "" && r.Operator == "contains" {
			return lerr("패턴이 비어 있습니다", "Pattern is empty")
		}
	case "pm", "notpm":
		r.words = strings.Fields(r.Pattern)
		if len(r.words) == 0 {
			return lerr("단어 목록이 비어 있습니다 (공백으로 구분)", "Word list is empty (separate words with spaces)")
		}
	case "length_gt":
		n, err := strconv.Atoi(strings.TrimSpace(r.Pattern))
		if err != nil || n < 0 {
			return lerr("length_gt 의 패턴은 숫자여야 합니다", "The pattern for length_gt must be a number")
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
			return true, fmt.Sprintf("len %d > %d", len(v), r.num)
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
	fillEnglishNames(ok, defaults)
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
		return lerr("룰 ID %d 는 이미 있습니다", "Rule ID %d already exists", r.ID)
	}
	if !isNew && !found {
		return lerr("룰 ID %d 를 찾을 수 없습니다", "Rule ID %d not found", r.ID)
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
		return lerr("룰 ID %d 를 찾을 수 없습니다", "Rule ID %d not found", id)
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

// fillEnglishNames 는 1.1 이전에 만들어진 rules.json 에 영어 이름을 채운다.
// 기본 룰과 ID·한국어 이름이 같은 룰에만 채우므로, 사용자가 고친 룰은 건드리지 않는다.
func fillEnglishNames(list []*Rule, defaults []byte) {
	var defs []Rule
	if json.Unmarshal(defaults, &defs) != nil {
		return
	}
	byID := map[int]Rule{}
	for _, d := range defs {
		byID[d.ID] = d
	}
	for _, r := range list {
		d, ok := byID[r.ID]
		if !ok || r.NameEN != "" || d.Name != r.Name {
			continue
		}
		r.NameEN = d.NameEN
		if r.Description == d.Description {
			r.DescriptionEN = d.DescriptionEN
		}
	}
}

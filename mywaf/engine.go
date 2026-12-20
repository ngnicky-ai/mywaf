package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"path"
	"regexp"
	"strings"
)

// ---------- ① 파싱: 요청을 검사 대상(target)별 값 목록으로 펼친다 ----------

type Field struct {
	Name  string // 예: ARGS:id, HEADERS:Referer
	Value string
}

type ReqData struct {
	F map[string][]Field
}

func (d *ReqData) add(target, name, v string) {
	d.F[target] = append(d.F[target], Field{name, v})
}

func Extract(r *http.Request, body []byte) *ReqData {
	d := &ReqData{F: map[string][]Field{}}
	d.add("METHOD", "METHOD", r.Method)
	uri := r.RequestURI
	if uri == "" {
		uri = r.URL.RequestURI()
	}
	d.add("URI", "URI", uri)
	d.add("PATH", "PATH", r.URL.Path)
	if r.URL.RawQuery != "" {
		d.add("QUERY", "QUERY", r.URL.RawQuery)
	}
	parseArgs(d, r.URL.RawQuery)

	for name, vals := range r.Header {
		if name == "Cookie" {
			continue
		}
		for _, v := range vals {
			d.add("HEADERS", "HEADERS:"+name, v)
		}
	}
	d.add("UA", "User-Agent", r.UserAgent())

	// 쿠키는 직접 파싱한다. 표준 r.Cookies() 는 따옴표·역슬래시가 든 값을 버려서 우회 통로가 된다.
	for _, line := range r.Header.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
			if k == "" {
				continue
			}
			d.add("COOKIES", "COOKIES:"+k, tolerantUnescape(v, false))
		}
	}

	if len(body) > 0 {
		d.add("BODY", "BODY", string(body))
		ct, params, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		switch {
		case ct == "application/x-www-form-urlencoded":
			parseArgs(d, string(body))
		case ct == "application/json" || strings.HasSuffix(ct, "+json"):
			parseJSON(d, body)
		case ct == "multipart/form-data":
			parseMultipart(d, body, params["boundary"])
		}
	}
	return d
}

func parseArgs(d *ReqData, q string) {
	for _, pair := range strings.Split(q, "&") {
		if pair == "" {
			continue
		}
		k, v, _ := strings.Cut(pair, "=")
		k, v = tolerantUnescape(k, true), tolerantUnescape(v, true)
		d.add("ARGS_NAMES", "ARGS_NAMES", k)
		d.add("ARGS", "ARGS:"+k, v)
	}
}

func parseJSON(d *ReqData, body []byte) {
	var root any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		return
	}
	var walk func(p string, v any, depth int)
	walk = func(p string, v any, depth int) {
		if depth > 32 {
			return
		}
		switch x := v.(type) {
		case map[string]any:
			for k, vv := range x {
				d.add("ARGS_NAMES", "ARGS_NAMES", k)
				walk(p+"."+k, vv, depth+1)
			}
		case []any:
			for i, vv := range x {
				walk(fmt.Sprintf("%s[%d]", p, i), vv, depth+1)
			}
		case string:
			d.add("ARGS", "ARGS:json"+p, x)
		case json.Number:
			d.add("ARGS", "ARGS:json"+p, x.String())
		}
	}
	walk("", root, 0)
}

func parseMultipart(d *ReqData, body []byte, boundary string) {
	if boundary == "" {
		return
	}
	mr := multipart.NewReader(bytes.NewReader(body), boundary)
	for i := 0; i < 200; i++ {
		p, err := mr.NextPart()
		if err != nil {
			return
		}
		name := p.FormName()
		data, _ := io.ReadAll(io.LimitReader(p, 64<<10))
		if fn := p.FileName(); fn != "" {
			d.add("FILES", "FILES:"+name, fn)
			d.add("FILES_CONTENT", "FILES_CONTENT:"+fn, string(data[:min(len(data), 8192)]))
		} else {
			d.add("ARGS_NAMES", "ARGS_NAMES", name)
			d.add("ARGS", "ARGS:"+name, string(data))
		}
	}
}

// ---------- ② 정규화: 인코딩·대소문자·주석으로 숨긴 공격을 드러낸다 ----------

var (
	reVersionedComment = regexp.MustCompile(`(?s)/\*!\d*(.*?)\*/`) // MySQL /*!50000select*/
	reComment          = regexp.MustCompile(`(?s)/\*.*?\*/`)
	reOpenComment      = regexp.MustCompile(`(?s)/\*.*$`)
	reWS               = regexp.MustCompile(`\s+`)
)

func transform(v string, ts []string) string {
	for _, t := range ts {
		switch t {
		case "urldecode": // 이중·삼중 인코딩까지 풀어 본다
			for i := 0; i < 3; i++ {
				n := tolerantUnescape(v, false)
				if n == v {
					break
				}
				v = n
			}
		case "htmldecode":
			for i := 0; i < 2; i++ {
				n := html.UnescapeString(v)
				if n == v {
					break
				}
				v = n
			}
		case "lowercase":
			v = strings.ToLower(v)
		case "compress_ws":
			v = reWS.ReplaceAllString(v, " ")
		case "remove_ws":
			v = reWS.ReplaceAllString(v, "")
		case "remove_comments":
			v = reVersionedComment.ReplaceAllString(v, " $1 ")
			v = reComment.ReplaceAllString(v, " ")
			v = reOpenComment.ReplaceAllString(v, " ")
		case "normalize_path":
			v = path.Clean("/" + strings.ReplaceAll(v, "\\", "/"))
		case "remove_nulls":
			v = strings.ReplaceAll(v, "\x00", "")
		}
	}
	return v
}

// ---------- ③ 매칭 + ④ 점수 + ⑤ 판정 ----------

type Match struct {
	RuleID   int    `json:"rule_id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Target   string `json:"target"`
	Value    string `json:"value"`
	Mode     string `json:"mode"` // 이 룰에 실제 적용된 모드
}

type Verdict struct {
	Action     string  `json:"action"`      // pass | detected | blocked
	Score      int     `json:"score"`       // 걸린 룰 점수 합계
	BlockScore int     `json:"block_score"` // 차단 판정에 쓰이는 점수(탐지 전용 룰 제외)
	Forced     bool    `json:"forced"`      // 즉시 차단 룰에 걸림
	Matches    []Match `json:"matches"`
}

// Evaluate 는 모든 룰을 적용해 판정한다. p.Mode 가 off 이면 호출하지 않는다.
//
//	룰 모드 inherit : 전체 모드를 따른다
//	룰 모드 detect  : 기록만 하고 차단 점수에서 뺀다 (오탐 의심 룰을 관찰할 때)
//	룰 모드 block   : 걸리면 임계값과 무관하게 즉시 차단 (전체가 detect 여도)
func Evaluate(d *ReqData, rules []*Rule, p *Policy) Verdict {
	v := Verdict{Action: "pass", Matches: []Match{}}
	cache := map[string]string{}
	for _, r := range rules {
		if !r.Enabled || r.Mode == "off" {
			continue
		}
		eff := r.Mode
		if eff == "inherit" {
			eff = p.Mode
		}
		chain := strings.Join(r.Transforms, ",")
	targets:
		for _, t := range r.Targets {
			for _, f := range d.F[t] {
				key := chain + "\x00" + f.Value
				tv, ok := cache[key]
				if !ok {
					tv = transform(f.Value, r.Transforms)
					cache[key] = tv
				}
				if hit, frag := r.match(tv); hit {
					v.Matches = append(v.Matches, Match{
						RuleID: r.ID, Name: r.Name, Category: r.Category, Severity: r.Severity,
						Score: r.Score, Target: f.Name, Value: truncate(frag, 200), Mode: eff,
					})
					v.Score += r.Score
					if eff == "block" {
						v.BlockScore += r.Score
						if r.Mode == "block" {
							v.Forced = true
						}
					}
					break targets // 룰 하나는 요청당 한 번만 점수를 매긴다
				}
			}
		}
	}
	switch {
	case v.Forced || (p.Mode == "block" && v.BlockScore >= p.Threshold):
		v.Action = "blocked"
	case len(v.Matches) > 0:
		v.Action = "detected"
	}
	return v
}

// primaryCategory 는 가장 점수가 높은 매치의 유형을 대표 유형으로 쓴다.
func primaryCategory(ms []Match) string {
	best, cat := -1, ""
	for _, m := range ms {
		if m.Score > best {
			best, cat = m.Score, m.Category
		}
	}
	return cat
}

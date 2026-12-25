package main

import (
	"errors"
	"fmt"
	"net/http"
)

// LError 는 한국어·영어 메시지를 함께 가진 오류다.
// 관리 콘솔은 X-MyWAF-Lang 헤더로 언어를 알려 주고, fail() 이 그 언어로 응답한다.
// 서버 로그(journalctl)에는 한국어(Error())가 남는다.
type LError struct{ KO, EN string }

func (e *LError) Error() string { return e.KO }

// lerr 는 두 언어 메시지로 오류를 만든다. 인자가 있으면 두 형식 문자열에 똑같이 넣는다.
func lerr(ko, en string, a ...any) error {
	if len(a) > 0 {
		ko, en = fmt.Sprintf(ko, a...), fmt.Sprintf(en, a...)
	}
	return &LError{KO: ko, EN: en}
}

// langRW 는 요청이 고른 언어를 응답 쪽에 실어 나른다 (핸들러 시그니처를 바꾸지 않기 위해).
type langRW struct {
	http.ResponseWriter
	en bool
}

func (l *langRW) Flush() {
	if f, ok := l.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (l *langRW) Unwrap() http.ResponseWriter { return l.ResponseWriter }

func wantsEN(w http.ResponseWriter) bool {
	l, ok := w.(*langRW)
	return ok && l.en
}

// localize 는 오류·문자열을 응답 언어에 맞는 메시지로 바꾼다.
func localize(w http.ResponseWriter, m any) string {
	switch v := m.(type) {
	case string:
		return v
	case error:
		var le *LError
		if errors.As(v, &le) {
			if wantsEN(w) {
				return le.EN
			}
			return le.KO
		}
		return v.Error()
	}
	return fmt.Sprint(m)
}

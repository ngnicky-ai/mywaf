// MyWAF — 학습용 웹 방화벽.
// 리버스 프록시(기본 :8090)로 요청을 검사하고, 관리 콘솔(기본 :9090)에서
// 룰·모드·로그·통계를 관리한다. 외부 라이브러리 없이 Go 표준 라이브러리만 사용한다.
package main

import (
	"context"
	"embed"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const Version = "1.0.0"

//go:embed default_rules.json
var defaultRulesJSON []byte

//go:embed web
var webFS embed.FS

var startTime = time.Now()

func main() {
	listen := flag.String("listen", ":8090", "WAF 프록시 수신 주소")
	admin := flag.String("admin", ":9090", "관리 콘솔 수신 주소")
	dataDir := flag.String("data", "./data", "데이터 디렉터리 (룰·정책·로그)")
	flag.Parse()
	log.SetFlags(log.LstdFlags)

	if err := os.MkdirAll(*dataDir, 0o750); err != nil {
		log.Fatal(err)
	}
	pol, err := NewPolicyStore(filepath.Join(*dataDir, "policy.json"))
	if err != nil {
		log.Fatal(err)
	}
	rules, err := NewRuleStore(filepath.Join(*dataDir, "rules.json"), defaultRulesJSON)
	if err != nil {
		log.Fatal(err)
	}
	ev, err := NewEventStore(*dataDir)
	if err != nil {
		log.Fatal(err)
	}
	waf := NewWAF(rules, pol, ev)

	web, _ := fs.Sub(webFS, "web")
	adm, err := NewAdmin(*dataDir, waf, *listen, *admin, web)
	if err != nil {
		log.Fatal(err)
	}

	proxySrv := &http.Server{Addr: *listen, Handler: waf, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	adminSrv := &http.Server{Addr: *admin, Handler: adm, ReadHeaderTimeout: 10 * time.Second}

	go func() {
		log.Printf("MyWAF %s 프록시 %s → %s (모드 %s, 룰 %d개)", Version, *listen, pol.Get().Backend, pol.Get().Mode, len(rules.List()))
		if err := proxySrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()
	go func() {
		log.Printf("관리 콘솔 http://<서버IP>%s", *admin)
		if err := adminSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("종료 중…")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = proxySrv.Shutdown(ctx)
	_ = adminSrv.Shutdown(ctx)
	ev.Close()
}

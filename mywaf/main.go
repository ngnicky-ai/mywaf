// MyWAF — 학습용 웹 방화벽.
// 보호 대상마다 포트를 하나씩 열어(기본 :8090) 요청을 검사한 뒤 실제 웹 서버로 중계하고,
// 관리 콘솔(기본 :9090)에서 보호 대상·룰·모드·로그·통계를 관리한다.
// 외부 라이브러리 없이 Go 표준 라이브러리만 사용한다.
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

const Version = "1.1.0"

//go:embed default_rules.json
var defaultRulesJSON []byte

//go:embed web
var webFS embed.FS

var startTime = time.Now()

func main() {
	listen := flag.String("listen", ":8090", "첫 실행 때 만드는 기본 보호 대상의 수신 주소 (이후에는 콘솔에서 관리)")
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
	sites, err := NewSiteManager(filepath.Join(*dataDir, "sites.json"), waf, *admin, *listen, pol.Get().Backend)
	if err != nil {
		log.Fatal(err)
	}

	web, _ := fs.Sub(webFS, "web")
	adm, err := NewAdmin(*dataDir, waf, sites, *admin, web)
	if err != nil {
		log.Fatal(err)
	}

	log.Printf("MyWAF %s 시작 (전체 모드 %s, 룰 %d개)", Version, pol.Get().Mode, len(rules.List()))
	sites.StartAll() // 보호 대상마다 포트를 연다 — 하나가 실패해도 나머지와 콘솔은 계속 동작
	adminSrv := &http.Server{Addr: *admin, Handler: adm, ReadHeaderTimeout: 10 * time.Second}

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
	sites.ShutdownAll()
	_ = adminSrv.Shutdown(ctx)
	ev.Close()
}

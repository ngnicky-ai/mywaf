# MyWAF — Go로 만든 학습용 웹 방화벽

**MyWAF**는 Go 표준 라이브러리만으로 만든 리버스 프록시형 웹 방화벽(WAF)입니다.
요청을 펼치고(파싱), 인코딩·주석·대소문자로 숨긴 공격을 드러내고(정규화), 룰로 이상 점수를 매겨 **탐지·차단**합니다.
룰, 탐지·차단 현황, 실시간 로그, 통계는 내장 웹 콘솔에서 관리합니다.

![대시보드](images/images01.png)

- 외부 라이브러리 없음. 바이너리 하나로 동작하며 웹 콘솔은 바이너리 안에 들어 있습니다(`embed`).
- 정규식은 Go의 RE2 엔진을 씁니다. 처리 시간이 입력 길이에 비례하므로 정규식을 폭주시키는 ReDoS 공격이 불가능합니다.
- 룰과 정책은 콘솔에서 바꾸는 즉시 적용됩니다. 재시작할 필요가 없습니다.
- systemd 서비스로 설치되며, 전용 계정과 샌드박스 설정이 함께 적용됩니다.

> ⚠️ **교육용 프로젝트입니다.** 격리된 실습 환경에서 WAF의 동작 원리를 배우기 위해 만들었습니다. 실제 서비스를 보호하려면 OWASP CRS처럼 검증된 룰셋을 쓰는 WAF를 사용하세요.

---

## 주요 기능

| 구분 | 내용 |
|---|---|
| **탐지 엔진** | 검사 위치 12곳(ARGS, COOKIES, HEADERS, BODY, FILES 등), 변환 8종(urldecode 최대 3회, htmldecode, MySQL 주석 제거 등), 연산자 6종(regex, contains, pm, notpm, length_gt, eq) |
| **판정 방식** | 이상 점수 방식. 걸린 룰의 점수를 더해 임계값(기본 5) 이상이면 차단합니다. 약한 신호 하나로는 막지 않습니다. |
| **기본 룰 41개** | SQL 인젝션, XSS, LFI, 명령 실행, RFI, SSRF, PHP, 파일 업로드, 스캐너, 프로토콜, 사이트 전용(11개 유형) |
| **동작 모드** | 전체 모드: `off` / `detect`(탐지만) / `block`(차단). 룰마다 따로 `inherit` / `detect` / `block`(즉시 차단) / `off`를 정할 수 있습니다. |
| **정책** | 신뢰 IP, 차단 IP, IP당 요청 수 제한, 검사할 본문 크기 한도, 관리 콘솔 허용 IP |
| **관리 콘솔** | 대시보드, 실시간 로그(SSE), 이벤트 상세, 룰 관리·편집, 룰 테스터, 정책, 감사 로그 |
| **콘솔 보안** | PBKDF2-SHA256 비밀번호 해시, 첫 로그인 시 비밀번호 변경 강제, 로그인 실패 5회 시 5분 잠금, CSRF 방어 헤더, CSP, 관리자 IP 제한, 감사 로그 |

## 구조

```
 사용자 / 공격자 ──▶ MyWAF 프록시 :8090 ──(통과한 요청만)──▶ 보호 대상 웹 서버
                        │ ① 파싱 ② 정규화 ③ 룰 매칭 ④ 이상 점수 ⑤ 판정
                        ▼
 관리자 브라우저 ──▶ 관리 콘솔 :9090  ◀──▶  데이터 디렉터리
                     (REST API · SSE)       rules.json · policy.json · events.jsonl
                                            stats.json · users.json · audit.jsonl
```

```
mywaf/
├── main.go             시작·종료, 프록시(:8090)와 콘솔(:9090) 기동
├── waf.go              프록시 처리 순서, 요청 수 제한, 차단 페이지
├── engine.go           파싱·정규화·룰 매칭·이상 점수·판정
├── rules.go            룰 구조·검증·저장
├── policy.go           정책 구조·검증·저장
├── events.go           이벤트 저장·통계·실시간 구독
├── admin.go            관리 API·인증·감사 로그
├── util.go             공용 함수 (잘못된 인코딩도 끝까지 푸는 URL 디코더 등)
├── default_rules.json  기본 룰 41개 (첫 실행 때 rules.json으로 복사)
├── web/                관리 콘솔 (HTML·CSS·순수 JavaScript)
├── deploy/             systemd 유닛, 설치·제거 스크립트
└── tools/waftest.sh    공격·정상 요청 시험 세트
```

## 빠르게 실행하기

Go 1.24 이상이 필요합니다.

```bash
git clone https://github.com/ngnicky-ai/mywaf.git
cd mywaf/mywaf
go build -o mywaf .
./mywaf -listen :8090 -admin :9090 -data ./data
```

| 옵션 | 기본값 | 설명 |
|---|---|---|
| `-listen` | `:8090` | WAF 프록시 수신 주소 |
| `-admin` | `:9090` | 관리 콘솔 수신 주소 |
| `-data` | `./data` | 데이터 디렉터리 (룰·정책·계정·로그) |

처음 실행하면 데이터 디렉터리에 기본 룰과 정책 파일이 만들어집니다.

1. 브라우저에서 `http://<서버IP>:9090`에 접속해 **admin / admin**으로 로그인합니다. 로그인하자마자 비밀번호를 바꾸라는 화면이 나옵니다.
2. **정책** 화면에서 보호할 웹 서버 주소(기본 `http://127.0.0.1:8080`)를 지정합니다.
3. 사용자가 `http://<서버IP>:8090`으로 접속하게 합니다.

> 관리 콘솔은 기본적으로 `127.0.0.1`과 `192.168.16.1`에서만 접속할 수 있습니다. 다른 PC에서 접속하려면 서버에서 `data/policy.json`의 `admin_allow`에 그 PC의 IP를 추가한 뒤 다시 시작하세요. 콘솔에서 허용 IP를 바꿀 때 자기 IP를 목록에서 빼면 저장이 거부됩니다. 스스로 접속을 잃지 않게 하기 위한 장치입니다.

## 서비스로 설치 (systemd)

```bash
cd mywaf/mywaf
sudo ./deploy/install.sh                   # 빌드 → 전용 계정 mywaf 생성 → /usr/local/bin, /var/lib/mywaf 배치 → 서비스 시작
sudo ./deploy/install.sh --import ./data   # 개발하며 쓰던 데이터를 그대로 가져올 때
```

| 명령 | 용도 |
|---|---|
| `systemctl status mywaf` · `journalctl -u mywaf -f` | 상태와 로그 확인 |
| `sudo systemctl restart mywaf` | 재시작 (룰·정책을 바꿀 때는 필요 없음) |
| `sudo rm /var/lib/mywaf/users.json && sudo systemctl restart mywaf` | 관리자 비밀번호를 잊었을 때. admin/admin 계정이 다시 만들어집니다. |
| `sudo ./deploy/uninstall.sh` / `--purge` | 제거. `--purge`를 붙이면 데이터까지 지웁니다. |

서비스에는 `User=mywaf`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/mywaf`, `NoNewPrivileges`, 빈 `CapabilityBoundingSet` 같은 샌드박스 설정이 적용되어 있습니다. `systemd-analyze security` 점수는 4.7(OK)입니다.

## 시연 화면

**대시보드.** 전체 요청, 탐지, 차단, 공격 비율과 현재 모드를 보여 줍니다. 아래로는 시간대별 요청 그래프(차단·탐지·정상), 공격 유형, 상위 공격 IP가 이어집니다.

![대시보드 상단](images/images01.png)

**대시보드 하단.** 많이 걸린 룰과 공격받은 경로입니다. 룰을 누르면 그 룰에 걸린 로그로 이동합니다.

![대시보드 하단](images/images02.png)

**룰 테스터.** 가상 요청을 만들어 현재 정책에서 어떻게 판정되는지 확인합니다. 실제 트래픽에는 영향이 없습니다. 예시 버튼으로 SQLi, XSS, 경로 이동, 명령 실행, Log4Shell, 오탐 확인용 문장 검색 등을 바로 채울 수 있습니다.

![룰 테스터](images/images03.png)

**룰 관리.** 룰마다 사용 여부를 켜고 끄고, 룰 모드(전체 따름, 탐지만, 즉시 차단)를 바꾸고, 편집하고, 삭제합니다. 저장하는 즉시 적용됩니다.

![룰 관리](images/images04.png)

## 룰 형식

```json
{
  "id": 100102,
  "name": "SQLi - 따옴표 참 조건(' or '1'='1)",
  "category": "sqli",
  "targets": ["ARGS", "COOKIES"],
  "transforms": ["urldecode", "remove_comments", "compress_ws", "lowercase"],
  "operator": "regex",
  "pattern": "['\"]\\s*(?:(?:or|and|xor)\\b|\\|\\||&&)\\s*['\"(]?\\w+['\")]?\\s*(?:=|<>|!=|<|>|\\blike\\b|\\bis\\b)",
  "score": 5,
  "severity": "critical",
  "mode": "inherit",
  "enabled": true
}
```

| 전체 모드 \ 룰 모드 | inherit | detect | block | off |
|---|---|---|---|---|
| **off** | 검사하지 않음 (차단 IP만 적용) | | | |
| **detect** | 기록만 | 기록만 | 즉시 차단 | 검사 안 함 |
| **block** | 합계가 임계값 이상이면 차단 | 기록만 (합계에서 제외) | 즉시 차단 | 검사 안 함 |

사용자 정의 룰은 콘솔에서 추가합니다. ID는 109001부터 차례로 붙습니다.

## 시험 결과

시험 환경은 격리된 실습 랩입니다. 취약한 쇼핑몰 앱 앞에 MyWAF를 두었고, 공격은 별도의 Kali 서버에서 보냈습니다.

```bash
# 공격 서버에서 실행 (차단 모드)
./tools/waftest.sh http://<WAF서버>:8090
VERBOSE=0 ./tools/waftest.sh http://<WAF서버>:8090   # 요약만 출력
```

| 시험 | 결과 |
|---|---|
| 자체 시험 세트 (공격 51건, 정상 15건) | 차단 51/51 (100%), 오탐 0/15 |
| 같은 세트로 ModSecurity 3.0.18 + OWASP CRS 4.31 (PL1) | 차단 45/51 (88%), 오탐 0/15 |
| sqlmap 기본 설정 | 시도 87회 모두 403, "주입할 수 없음"으로 결론 |
| ab 2,000건, 동시 20 | 직접 접속 5.9 ms → MyWAF 경유 10.7 ms (처리량 1,868 req/s), 메모리 약 15 MB |
| 정상 크롤링 30페이지 | 오탐 0건 |

> 100%는 **룰을 만들면서 함께 만든 시험 세트**로 잰 값입니다. 홈 어드밴티지가 있다는 뜻입니다. CRS는 이보다 훨씬 넓은 범위를 다루는, 실전에서 검증된 룰셋입니다. 위 표는 두 제품의 우열이 아니라 학습 결과로만 봐 주세요.

## 한계

- 요청만 검사하고 응답은 검사하지 않습니다.
- 룰 41개는 공격 유형별 대표 패턴입니다.
- 이벤트 검색은 메모리에 있는 최근 20,000건까지만 됩니다. 이벤트 원본은 `events.jsonl`에 남습니다.
- 관리자 권한은 한 종류뿐입니다.

## 주의

`tools/waftest.sh`는 WAF 탐지를 확인하기 위한 시험 요청을 보냅니다. **본인이 소유하거나 허가받은 시스템에만** 사용하세요.

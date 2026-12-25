# MyWAF — a learning web application firewall written in Go

[한국어](README.md) | **English**

**MyWAF** is a reverse-proxy web application firewall (WAF) built with nothing but the Go standard library.
It parses each request, normalizes it to expose attacks hidden behind encoding, comments or mixed case, scores it against a rule set (anomaly scoring), and then **detects or blocks** it.
Rules, detection and blocking status, live logs and statistics are managed from a built-in web console.

![Dashboard](images/image_en_01.png)

- No third-party libraries. A single binary, with the web console embedded in it (`embed`).
- Regular expressions run on Go's RE2 engine. Matching time grows linearly with input length, so ReDoS (catastrophic backtracking) attacks are not possible.
- **Protects several web servers at once.** Each target gets its own WAF port (e.g. :8090 → shop, :8091 → board), and targets are added, edited and deleted from the console.
- Targets, rules and policy apply as soon as you change them in the console. No restart needed.
- **The console switches between dark and light themes, and between Korean and English.** Use the buttons at the top right; your choice is saved in the browser.
- Installs as a systemd service with a dedicated account and sandbox settings.

> ⚠️ **This is an educational project.** It was built to learn how a WAF works, in an isolated lab. To protect a real service, use a WAF with a proven rule set such as the OWASP CRS.

---

## Features

| Area | Details |
|---|---|
| **Detection engine** | 12 inspection locations (ARGS, COOKIES, HEADERS, BODY, FILES, …), 8 transforms (urldecode up to 3 passes, htmldecode, MySQL comment removal, …), 6 operators (regex, contains, pm, notpm, length_gt, eq) |
| **Verdict** | Anomaly scoring. The scores of all matched rules are added up; at or above the threshold (default 5) the request is blocked. A single weak signal does not block. |
| **41 default rules** | SQL injection, XSS, LFI, command execution, RFI, SSRF, PHP, file upload, scanners, protocol, site-specific (11 categories) |
| **Targets** | Register several WAF port → real web server pairs. Each target can be switched on/off and given its own mode (inherit / detect / block / no inspection). Duplicate ports, ports already in use, ports below 1024 and addresses pointing back at MyWAF itself (proxy loops) are refused. |
| **Modes** | Global mode: `off` / `detect` (log only) / `block`. Each rule can also be set to `inherit` / `detect` / `block` (block immediately) / `off`. |
| **Policy** | Trusted IPs, blocked IPs, per-IP rate limit, request body inspection limit, console allowed IPs |
| **Admin console** | Dashboard (per-target filter and totals), live logs (SSE, target filter), event detail, target management, rule management and editing, rule tester, policy, audit log |
| **Theme · language** | Dark and light themes, Korean and English. The first visit follows the browser's color scheme and language. In English, API error messages are returned in English too (`X-MyWAF-Lang: en` header), and rules show `name_en` / `description_en`. The block page shows both languages. |
| **Console security** | PBKDF2-SHA256 password hashes, forced password change on first login, 5-minute lockout after 5 failed logins, CSRF header check, CSP, admin IP allow list, audit log |

## Architecture

```
 user / attacker ──▶ MyWAF :8090 ──(only passed requests)──▶ shop    127.0.0.1:8080
                 ──▶ MyWAF :8091 ──(only passed requests)──▶ board   127.0.0.1:8888
                 ──▶ MyWAF :809x …  one more port for each target you add
                        │ ① parse ② normalize ③ match rules ④ anomaly score ⑤ verdict (rules are shared)
                        ▼
 admin browser ──▶ admin console :9090  ◀──▶  data directory
                   (REST API · SSE)           sites.json · rules.json · policy.json
                                              events.jsonl · stats.json · users.json · audit.jsonl
```

```
mywaf/
├── main.go             startup and shutdown, starts the targets and the console (:9090)
├── sites.go            add / edit / delete targets, manages each target's listening port
├── waf.go              proxy request flow, rate limiting, block page
├── engine.go           parsing, normalization, rule matching, anomaly scoring, verdict
├── rules.go            rule structure, validation, storage
├── policy.go           policy structure, validation, storage
├── events.go           event storage, statistics, live subscription
├── admin.go            admin API, authentication, audit log
├── i18n.go             Korean / English API error messages
├── util.go             shared helpers (a URL decoder that copes with malformed encoding, …)
├── default_rules.json  41 default rules (copied to rules.json on first run)
├── web/                admin console (HTML, CSS, plain JavaScript; i18n.js = theme/language switch and English dictionary)
├── deploy/             systemd unit, install and uninstall scripts
└── tools/waftest.sh    attack and normal request test set
```

## Quick start

Requires Go 1.24 or later.

```bash
git clone https://github.com/ngnicky-ai/mywaf.git
cd mywaf/mywaf
go build -o mywaf .
./mywaf -listen :8090 -admin :9090 -data ./data
```

| Option | Default | Description |
|---|---|---|
| `-listen` | `:8090` | Port of the default target created on first run (managed from the console afterwards) |
| `-admin` | `:9090` | Admin console listen address |
| `-data` | `./data` | Data directory (rules, policy, accounts, logs) |

On first run, the default rule and policy files are created in the data directory.

1. Open `http://<server IP>:9090` and sign in as **admin / admin**. You will be asked to change the password right away.
2. Register the web servers to protect on the **Targets** page. One target, `:8090 → http://127.0.0.1:8080`, exists from the start. Add more with **+ Add target** (e.g. WAF port `8091`, target `http://127.0.0.1:8888`).
3. Have users connect to each target's WAF port (`http://<server IP>:8090`, `:8091`, …). Block the real servers' original ports with a firewall so the WAF cannot be bypassed.

> By default the admin console only accepts connections from `127.0.0.1` and `192.168.16.1`. To reach it from another PC, add that PC's IP to `admin_allow` in `data/policy.json` on the server and restart. When you edit the allowed IPs in the console, saving is refused if your own IP would be removed, so you cannot lock yourself out.

To switch the console to English, press **EN** at the top right (on the sign-in page too). The ☀ / ☾ button switches between light and dark.

## Install as a service (systemd)

```bash
cd mywaf/mywaf
sudo ./deploy/install.sh                   # build → create the mywaf account → place in /usr/local/bin and /var/lib/mywaf → start the service
sudo ./deploy/install.sh --import ./data   # bring over the data you used during development
```

| Command | Purpose |
|---|---|
| `systemctl status mywaf` · `journalctl -u mywaf -f` | Check status and logs |
| `sudo systemctl restart mywaf` | Restart (not needed when changing rules or policy) |
| `sudo rm /var/lib/mywaf/users.json && sudo systemctl restart mywaf` | Forgot the admin password: the admin/admin account is recreated |
| `sudo ./deploy/uninstall.sh` / `--purge` | Uninstall. `--purge` also deletes the data. |

The service runs with sandbox settings such as `User=mywaf`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/mywaf`, `NoNewPrivileges` and an empty `CapabilityBoundingSet`. Its `systemd-analyze security` score is 4.7 (OK).

## Screenshots

These screenshots use the light theme in English. Server logs and audit log details stay in Korean.

**Dashboard.** Total requests, detected, blocked, attack ratio and the current mode. Below them: requests over time (blocked / detected / normal), requests by target, attack categories, top attacking IPs, top rules and attacked paths. Click a target name to see only that target.

![Dashboard](images/image_en_01.png)

**Live logs.** Detected and blocked events arrive instantly over SSE. Filter by target, verdict, category, IP, or URI / rule name. Click a row to open the detail panel with the matched rules, matched strings and request body; you can block the IP from there.

![Live logs](images/image_en_02.png)

**Rules.** Switch each rule on or off, change its rule mode (inherit, detect only, block now, off), edit or delete it. Changes apply as soon as you save. In English, rules show their English name and description.

![Rules](images/image_en_03.png)

**Policy.** Click an operating mode (off / detect / block) to switch immediately. Set the block threshold, body inspection limit, per-IP rate limit, blocked IPs, trusted IPs and console allowed IPs.

![Policy](images/image_en_04.png)

The console also has target management, a rule tester (preview the verdict for a test request) and a settings / audit log page.

## Targets API

| Method · path | Function |
|---|---|
| `GET /api/sites` | List (with listening status and requests / detected / blocked over the last hour) |
| `POST /api/sites` | Add — `{"name":"bWAPP","port":8091,"backend":"http://127.0.0.1:8888","mode":"inherit","enabled":true}` |
| `PUT /api/sites/{id}` | Edit — reopens the listening port only when the port or on/off state changes; rolls back if the new port cannot be opened |
| `DELETE /api/sites/{id}` | Delete — closes the port. Past logs are kept |

Dashboard statistics and event search accept `?site=<id>` to show a single target. When upgrading from 1.0, the old backend address is converted into one default target automatically.

Send `X-MyWAF-Lang: en` with any API request to receive error messages in English.

## Rule format

```json
{
  "id": 100102,
  "name": "SQLi - 따옴표 참 조건(' or '1'='1)",
  "name_en": "SQLi - quoted tautology (' or '1'='1)",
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

| Global mode \ rule mode | inherit | detect | block | off |
|---|---|---|---|---|
| **off** | not inspected (blocked IPs still apply) | | | |
| **detect** | log only | log only | block immediately | not evaluated |
| **block** | block when the total reaches the threshold | log only (left out of the total) | block immediately | not evaluated |

Custom rules are added from the console; their IDs start at 109001.
`name_en` and `description_en` are the name and description shown in the English console. Both are optional; when empty, the Korean name is shown. For a `rules.json` from before 1.2, English names are filled in on first start, but only for rules whose name still matches the default rule.

## Test results

Tests ran in an isolated lab: MyWAF in front of a deliberately vulnerable shop app, with attacks sent from a separate Kali server.

```bash
# run on the attacking server (block mode)
./tools/waftest.sh http://<WAF server>:8090
VERBOSE=0 ./tools/waftest.sh http://<WAF server>:8090   # summary only
```

| Test | Result |
|---|---|
| Own test set (51 attacks, 15 normal requests) | 51/51 blocked (100%), 0/15 false positives |
| Same set against ModSecurity 3.0.18 + OWASP CRS 4.31 (PL1) | 45/51 blocked (88%), 0/15 false positives |
| sqlmap, default settings | all 87 attempts got 403; sqlmap concluded the parameter is not injectable |
| ab, 2,000 requests, concurrency 20 | direct 5.9 ms → through MyWAF 10.7 ms (1,868 req/s), about 15 MB memory |
| Normal crawl of 30 pages | 0 false positives |

> The 100% figure comes from **a test set written alongside the rules**, so MyWAF has home advantage. CRS is a field-proven rule set that covers far more ground. Read the table as a learning result, not as a comparison of the two products.

## Limitations

- Only requests are inspected, not responses.
- The 41 rules are representative patterns for each attack category.
- Event search covers only the latest 20,000 events held in memory. The full events remain in `events.jsonl`.
- There is only one admin role.
- Targets are told apart by port only. Virtual hosting (several sites on one port by Host header) is not supported.
- Rules, threshold and IP lists are shared by all targets. Only the mode can differ per target.

## Caution

`tools/waftest.sh` sends test requests to check WAF detection. Use it **only on systems you own or are authorized to test**.

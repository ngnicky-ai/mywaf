#!/usr/bin/env bash
# MyWAF 제거 — 데이터(/var/lib/mywaf)는 --purge 를 줄 때만 지운다
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "root 권한으로 실행하세요 (sudo)"; exit 1; }
systemctl disable --now mywaf 2>/dev/null || true
rm -f /etc/systemd/system/mywaf.service /usr/local/bin/mywaf
systemctl daemon-reload
if [ "${1:-}" = "--purge" ]; then rm -rf /var/lib/mywaf; userdel mywaf 2>/dev/null || true; echo "데이터까지 삭제"; fi
echo "제거 완료"

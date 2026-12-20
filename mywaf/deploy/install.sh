#!/usr/bin/env bash
# MyWAF 설치 스크립트 — 소스 디렉터리(~/mywaf)에서 실행
#   sudo ./deploy/install.sh                  새로 설치 (초기 계정 admin/admin)
#   sudo ./deploy/install.sh --import ./data  개발 중 쓰던 데이터(룰·정책·계정·로그) 가져오기
set -euo pipefail
cd "$(dirname "$0")/.."
IMPORT=""
[ "${1:-}" = "--import" ] && IMPORT="${2:?가져올 데이터 디렉터리를 지정하세요}"
[ "$(id -u)" = 0 ] || { echo "root 권한으로 실행하세요 (sudo)"; exit 1; }

echo "[1/5] 빌드"
if command -v go >/dev/null; then
  sudo -u "${SUDO_USER:-root}" go build -trimpath -ldflags "-s -w" -o mywaf .
fi
[ -x ./mywaf ] || { echo "mywaf 바이너리가 없습니다 (Go 설치 또는 미리 빌드 필요)"; exit 1; }

echo "[2/5] 서비스 계정 mywaf 생성"
id mywaf >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin mywaf

echo "[3/5] 파일 배치"
systemctl stop mywaf 2>/dev/null || true
install -m 0755 mywaf /usr/local/bin/mywaf
install -d -m 0750 -o mywaf -g mywaf /var/lib/mywaf
if [ -n "$IMPORT" ]; then
  cp -a "$IMPORT"/. /var/lib/mywaf/
  echo "      $IMPORT → /var/lib/mywaf 가져옴"
fi
chown -R mywaf:mywaf /var/lib/mywaf
chmod -R u=rwX,g=rX,o= /var/lib/mywaf
install -m 0644 deploy/mywaf.service /etc/systemd/system/mywaf.service

echo "[4/5] 서비스 등록 및 시작"
systemctl daemon-reload
systemctl enable --now mywaf

echo "[5/5] 확인"
sleep 1.5
systemctl --no-pager --lines=0 status mywaf | head -5
curl -fsS http://127.0.0.1:9090/api/health && echo
echo "설치 완료 — 프록시 http://<서버IP>:8090 · 관리 콘솔 http://<서버IP>:9090"

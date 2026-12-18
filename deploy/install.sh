#!/usr/bin/env bash
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo 'Run this installer as root, for example: sudo ./deploy/install.sh' >&2
  exit 1
fi

ROOT=$(cd "$(dirname "$0")/.." && pwd)
BIN="$ROOT/dist/server-monitor"
if [[ ! -f "$BIN" ]]; then
  case "$(uname -m)" in
    x86_64|amd64) BIN="$ROOT/dist/server-monitor-linux-amd64" ;;
    aarch64|arm64) BIN="$ROOT/dist/server-monitor-linux-arm64" ;;
  esac
fi
[[ -f "$BIN" ]] || { echo 'Missing dist/server-monitor. Copy the matching Linux binary there or run ./build.sh first.' >&2; exit 1; }
command -v systemctl >/dev/null || { echo 'This installer requires systemd.' >&2; exit 1; }
command -v visudo >/dev/null || { echo 'Install sudo before configuring the UFW helper.' >&2; exit 1; }
command -v python3 >/dev/null || { echo 'Install python3 before configuring the UFW helper.' >&2; exit 1; }
visudo -cf "$ROOT/deploy/server-monitor.sudoers"

if ! id server-monitor >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/server-monitor --create-home --shell /usr/sbin/nologin server-monitor
fi
usermod -a -G adm server-monitor
install -d -o server-monitor -g server-monitor -m 0750 /var/lib/server-monitor
install -o root -g root -m 0755 "$BIN" /usr/local/bin/server-monitor
install -o root -g root -m 0755 "$BIN" /usr/local/sbin/server-monitor-update
install -o root -g root -m 0755 "$ROOT/deploy/monitor-ufw" /usr/local/sbin/monitor-ufw

install -o root -g root -m 0440 "$ROOT/deploy/server-monitor.sudoers" /etc/sudoers.d/server-monitor
install -o root -g root -m 0644 "$ROOT/deploy/server-monitor.service" /etc/systemd/system/server-monitor.service

created_password=0
if [[ ! -f /etc/server-monitor.env ]]; then
  password=${MONITOR_PASSWORD:-$(openssl rand -hex 24)}
  cat >/etc/server-monitor.env <<EOF
MONITOR_ADDR=127.0.0.1:28081
MONITOR_USER=admin
MONITOR_PASSWORD=$password
MONITOR_COOKIE_SECURE=true
MONITOR_DATA_DIR=/var/lib/server-monitor
MONITOR_UFW_HELPER=/usr/local/sbin/monitor-ufw
MONITOR_TRUSTED_PROXIES=127.0.0.1/32,::1/128
EOF
  chmod 0600 /etc/server-monitor.env
  created_password=1
fi

systemctl daemon-reload
systemctl enable server-monitor.service
systemctl restart server-monitor.service
systemctl --no-pager --full status server-monitor.service

if [[ $created_password -eq 1 ]]; then
  printf '\nInitial login\n  username: admin\n  password: %s\n\nSave this password now. It is stored in /etc/server-monitor.env.\n' "$password"
else
  printf '\nExisting /etc/server-monitor.env was preserved.\n'
fi
printf 'The service listens on 127.0.0.1:28081. Put it behind an HTTPS reverse proxy.\n'

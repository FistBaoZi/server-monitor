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
command -v visudo >/dev/null || { echo 'Install sudo before configuring the firewall helper.' >&2; exit 1; }
command -v python3 >/dev/null || { echo 'Install python3 before configuring the firewall helper.' >&2; exit 1; }
visudo -cf "$ROOT/deploy/server-monitor.sudoers"

read_env_value() {
  local key=$1
  if [[ -f /etc/server-monitor.env ]]; then
    sed -n "s/^${key}=//p" /etc/server-monitor.env | head -n 1
  fi
}

backend=nftables
[[ -z ${FIREWALL_BACKEND:-} || ${FIREWALL_BACKEND} == nftables ]] || { echo 'This program only uses nftables.' >&2; exit 1; }
if ! command -v nft >/dev/null; then
  echo 'nftables is not installed. Install the nftables package first.' >&2
  exit 1
fi

if ! id server-monitor >/dev/null 2>&1; then
  useradd --system --home-dir /var/lib/server-monitor --create-home --shell /usr/sbin/nologin server-monitor
fi
usermod -a -G adm server-monitor
install -d -o server-monitor -g server-monitor -m 0750 /var/lib/server-monitor
install -o root -g root -m 0755 "$BIN" /usr/local/bin/server-monitor
install -o root -g root -m 0755 "$BIN" /usr/local/sbin/server-monitor-update
install -o root -g root -m 0755 "$ROOT/deploy/monitor-ufw" /usr/local/sbin/monitor-ufw
install -o root -g root -m 0755 "$ROOT/deploy/monitor-nftables" /usr/local/sbin/monitor-nftables

if [[ $backend == nftables ]]; then
  if [[ $(read_env_value MONITOR_FIREWALL_BACKEND) != nftables ]]; then
    echo '正在将本工具已有的 UFW 封禁规则迁移到 nftables…'
  fi
  /usr/local/sbin/monitor-nftables migrate
  if command -v ufw >/dev/null && [[ -x /usr/sbin/ufw ]]; then
    /usr/sbin/ufw disable >/dev/null
  fi
  systemctl disable --now ufw.service >/dev/null 2>&1 || true
  systemctl enable nftables.service >/dev/null 2>&1 || true
  install -d -m 0755 /etc/nftables.d
  nft_include='include "/etc/nftables.d/*.nft"'
  if [[ ! -f /etc/nftables.conf ]]; then
    printf '# server-monitor nftables includes\n%s\n' "$nft_include" > /etc/nftables.conf
    chmod 0644 /etc/nftables.conf
  elif ! grep -Fqx "$nft_include" /etc/nftables.conf; then
    printf '\n# server-monitor nftables includes\n%s\n' "$nft_include" >> /etc/nftables.conf
  fi
fi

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
MONITOR_FIREWALL_BACKEND=$backend
MONITOR_FIREWALL_HELPER=/usr/local/sbin/monitor-$backend
MONITOR_UFW_HELPER=/usr/local/sbin/monitor-$backend
MONITOR_TRUSTED_PROXIES=127.0.0.1/32,::1/128
EOF
  chmod 0600 /etc/server-monitor.env
  created_password=1
else
  env_file=/etc/server-monitor.env
  tmp_file=$env_file.tmp
  awk -v backend="$backend" -v helper="/usr/local/sbin/monitor-$backend" '
    BEGIN { seen_backend=0; seen_helper=0; seen_legacy=0 }
    /^MONITOR_FIREWALL_BACKEND=/ { print "MONITOR_FIREWALL_BACKEND=" backend; seen_backend=1; next }
    /^MONITOR_FIREWALL_HELPER=/ { print "MONITOR_FIREWALL_HELPER=" helper; seen_helper=1; next }
    /^MONITOR_UFW_HELPER=/ { print "MONITOR_UFW_HELPER=" helper; seen_legacy=1; next }
    { print }
    END {
      if (!seen_backend) print "MONITOR_FIREWALL_BACKEND=" backend
      if (!seen_helper) print "MONITOR_FIREWALL_HELPER=" helper
      if (!seen_legacy) print "MONITOR_UFW_HELPER=" helper
    }
  ' "$env_file" > "$tmp_file"
  chmod 0600 "$tmp_file"
  chown root:root "$tmp_file"
  mv -f "$tmp_file" "$env_file"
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

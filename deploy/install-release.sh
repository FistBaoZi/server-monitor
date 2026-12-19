#!/usr/bin/env bash
set -euo pipefail

mode=${1:-deploy}
requested_backend=${2:-${FIREWALL_BACKEND:-nftables}}
service=server-monitor.service
release=https://github.com/FistBaoZi/server-monitor/releases/download/latest

fail() { printf '%s\n' "$*" >&2; exit 1; }

[[ $mode == deploy || $mode == update ]] || fail '用法：install-release.sh deploy|update'
[[ $requested_backend == nftables ]] || fail '本程序只使用 nftables 防火墙后端'
export FIREWALL_BACKEND=nftables
(( EUID == 0 )) || fail '请使用 sudo 或 root 运行。'
[[ -r /etc/os-release ]] || fail '需要 Ubuntu 或 Debian。'
# shellcheck source=/dev/null
. /etc/os-release
[[ ${ID:-} == ubuntu || ${ID:-} == debian ]] || fail '需要 Ubuntu 或 Debian。'
if [[ ! -d /run/systemd/system ]] || ! command -v systemctl >/dev/null; then
  fail '需要运行中的 systemd。'
fi
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) fail '仅支持 Linux amd64 和 arm64。' ;;
esac

command -v flock >/dev/null || fail '请先安装 util-linux。'
exec 9>/run/server-monitor-install.lock
flock -n 9 || fail '已有部署或更新任务正在运行。'
if [[ $mode == update ]]; then
  [[ -x /usr/local/bin/server-monitor && -f /etc/server-monitor.env &&
     -f /etc/systemd/system/server-monitor.service ]] || fail '未找到完整的安装，请先运行 deploy.sh。'
elif [[ -e /usr/local/bin/server-monitor && -f /etc/server-monitor.env ]]; then
  mode=update
fi

packages=()
[[ -s /etc/ssl/certs/ca-certificates.crt ]] || packages+=(ca-certificates)
command -v curl >/dev/null || packages+=(curl)
command -v python3 >/dev/null || packages+=(python3)
command -v visudo >/dev/null || packages+=(sudo)
command -v openssl >/dev/null || packages+=(openssl)
command -v nft >/dev/null || packages+=(nftables)
if (( ${#packages[@]} )); then
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y --no-remove "${packages[@]}"
fi

umask 077
work=$(mktemp -d /tmp/server-monitor.XXXXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
asset="server-monitor-linux-$arch.tar.gz"
download() {
  curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 3 \
    --connect-timeout 10 --max-time 180 --max-filesize "$2" -o "$1" "$release/$1"
}

printf '正在下载 %s 和 SHA-256 校验文件…\n' "$asset"
download SHA256SUMS.txt 65536
download "$asset" 50331648
expected=$(awk -v name="$asset" '$2 == name { print $1 }' SHA256SUMS.txt)
[[ $expected =~ ^[0-9a-fA-F]{64}$ ]] || fail '发布包缺少唯一有效的 SHA-256 校验值。'
printf '%s  %s\n' "$expected" "$asset" | sha256sum --check - || fail '校验失败，请稍后重试。'

# Only write the files the installer needs, never archive-provided paths or links.
python3 -I - "$arch" "$asset" <<'PY'
import pathlib
import shutil
import sys
import tarfile

arch, asset = sys.argv[1:]
binary = "server-monitor/dist/server-monitor-linux-" + arch
required = {binary, "server-monitor/deploy/install.sh", "server-monitor/deploy/monitor-ufw", "server-monitor/deploy/monitor-nftables",
            "server-monitor/deploy/server-monitor.sudoers", "server-monitor/deploy/server-monitor.service"}
with tarfile.open(asset, "r|gz") as archive:
    total = 0
    for count, member in enumerate(archive, 1):
        total += member.size
        if count > 256 or member.size < 0 or total > 128 * 1024 * 1024:
            sys.exit("发布包超出大小或文件数量限制。")
        if member.name not in required:
            continue
        if not member.isreg() or not 0 < member.size <= 32 * 1024 * 1024:
            sys.exit("发布包文件类型或大小无效。")
        path = pathlib.Path(member.name)
        path.parent.mkdir(parents=True, exist_ok=True)
        with archive.extractfile(member) as source, path.open("xb") as target:
            shutil.copyfileobj(source, target)
        required.remove(member.name)
if required:
    sys.exit("发布包缺少文件：" + ", ".join(sorted(required)))
with open(binary, "rb") as program:
    header = program.read(20)
if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != {"amd64": 62, "arm64": 183}[arch]:
    sys.exit("发布包中的程序与服务器架构不匹配。")
PY
visudo -cf server-monitor/deploy/server-monitor.sudoers

targets=(
  /usr/local/bin/server-monitor
  /usr/local/sbin/server-monitor-update
  /usr/local/sbin/monitor-ufw
  /usr/local/sbin/monitor-nftables
  /etc/nftables.conf
  /etc/nftables.d/server-monitor.nft
  /etc/sudoers.d/server-monitor
  /etc/systemd/system/server-monitor.service
)

rollback() {
  trap - EXIT
  printf '更新失败，正在恢复原安装…\n' >&2
  local i path failed=0
  for i in "${!targets[@]}"; do
    path=${targets[i]}
    if [[ -e backup/$i || -L backup/$i ]]; then
      cp -a --remove-destination -- "backup/$i" "$path" || failed=1
    else
      rm -f -- "$path" || failed=1
    fi
  done
  systemctl daemon-reload || failed=1
  systemctl "$previous_action" "$service" || failed=1
  if (( failed )); then
    printf '恢复未完成，备份保留在 %s/backup。\n' "$work" >&2
  else
    rm -rf -- "$work"
  fi
  exit 1
}

if [[ $mode == update ]]; then
  previous_action=stop
  if systemctl is-active --quiet "$service"; then previous_action=restart; fi
  mkdir backup
  for i in "${!targets[@]}"; do
    path=${targets[i]}
    if [[ -e $path || -L $path ]]; then
      cp -a -- "$path" "backup/$i"
    fi
  done
  trap rollback EXIT
fi

bash server-monitor/deploy/install.sh
# A Type=simple unit can report active briefly even if startup fails.
sleep 2
systemctl is-active --quiet "$service" || fail '服务启动失败，请查看 journalctl -u server-monitor。'
trap 'rm -rf -- "$work"' EXIT
printf '已安装 %s，服务正在运行。\n' "$asset"

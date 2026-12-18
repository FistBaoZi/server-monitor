#!/usr/bin/env bash
set -euo pipefail

main() {
  local script=${BASH_SOURCE[0]:-} dir installer
  if [[ -n $script && -f $script ]]; then
    dir=$(cd -- "$(dirname -- "$script")" && pwd)
    if [[ -f "$dir/install-release.sh" ]]; then
      exec bash "$dir/install-release.sh" update
    fi
  fi

  installer=$(curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 3 \
    --connect-timeout 10 --max-time 45 \
    https://raw.githubusercontent.com/FistBaoZi/server-monitor/main/deploy/install-release.sh)
  [[ -n $installer ]] || { echo '安装脚本下载失败。' >&2; exit 1; }
  exec bash -c "$installer" install-release.sh update
}
main

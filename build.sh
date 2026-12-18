#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p dist
CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dist/server-monitor .
printf 'Built %s\n' "$(pwd)/dist/server-monitor"

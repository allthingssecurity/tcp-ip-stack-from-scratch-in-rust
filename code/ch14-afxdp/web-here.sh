#!/bin/sh
# A small web server on this VM's own address for SECS seconds (Python's
# http.server on the kernel's stack), for rnc-out.sh to connect to.
# Usage: sh web-here.sh [PORT] [SECS]
D=$(dirname "$0")/out/www; mkdir -p "$D"
echo "hello from the kernel's stack" > "$D/index.html"
IP=$(ip -4 route get 1.1.1.1 |
  awk '{for (i = 1; i < NF; i++) if ($i == "src") print $(i + 1)}')
timeout "${2:-30}" python3 -m http.server "${1:-8000}" --bind "$IP" \
  --directory "$D"

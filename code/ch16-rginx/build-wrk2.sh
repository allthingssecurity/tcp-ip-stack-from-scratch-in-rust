#!/bin/sh
# Chapter 16: wrk2 (Gil Tene's constant-rate wrk) from source, for the
# tail-latency loads: wrk sends a connection's next request only when the
# last answer has come, so a stalled server is asked less and its stall is
# counted once (coordinated omission); wrk2 -R keeps sending on schedule
# and measures each request from when it should have been sent. Ubuntu has
# no package for it. Needs libssl-dev and zlib1g-dev (installed here).
# Usage: sh build-wrk2.sh     (installs ~/bin/wrk2)
set -e
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q \
  libssl-dev zlib1g-dev >/dev/null
mkdir -p ~/src ~/bin
cd ~/src
[ -d wrk2 ] || git clone -q https://github.com/giltene/wrk2.git
cd wrk2
echo "wrk2 commit $(git rev-parse --short HEAD) ($(git log -1 --format=%cs))"
make -s -j2 >make.log 2>&1 || { tail -30 make.log; exit 1; }
cp wrk ~/bin/wrk2
~/bin/wrk2 -v 2>&1 | head -1 || true

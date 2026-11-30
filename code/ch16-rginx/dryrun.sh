#!/bin/sh
# Chapter 16: the benchmark on one VM, server and client together, to
# check the harness before the measuring runs (phase 2 puts them on
# separate machines with mac-bench.sh). The server gets CPU 1, the client
# CPU 0 (taskset); nginx runs in chapter 13's network namespace k13 behind
# a veth pair, rginx behind tap0, so either way the client's stack is the
# VM's kernel and the server is across a virtual link. CPU per request is
# then the whole VM's, the client's share included.
# Usage: sh dryrun.sh nginx|rginx-tap SECS LOAD...
set -e
cd "$(dirname "$0")"
MODE=${1:?usage: dryrun.sh MODE SECS LOAD...}; SECS=$2; shift 2
case $MODE in
nginx)
  sh ../ch13-async/netns.sh up >/dev/null
  export NETNS=k13 LISTEN=10.0.1.2:80
  URL=http://10.0.1.2 ;;
rginx-tap) URL=http://10.0.0.2 ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
RATES=$(echo "$@" | tr ' ' '\n' | grep -c "^rate" || true)
SRV=$(($# * (SECS + 4) + RATES * (${RSECS:-30} - SECS) + 12))
CPUS=1 sh bench-server.sh "$MODE" "$SRV" > out/dry-server.txt 2>&1 &
S=$!
sleep 3
THREADS=1 taskset -c 0 sh bench-client.sh "$URL" "$SECS" "$@"
wait $S
echo "== server"
cat out/dry-server.txt

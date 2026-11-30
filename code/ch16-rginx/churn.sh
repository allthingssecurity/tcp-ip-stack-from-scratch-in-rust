#!/bin/sh
# Chapter 16: connection churn. wrk with "Connection: close" makes every
# request a new connection; the server closes first (RFC 9112 9.6), so
# every connection leaves a TIME-WAIT socket on the server's side, for 60
# s in rnet and in Linux. rnet keeps TIME-WAIT in its socket table
# (max_sockets, 1024 by default); Linux keeps it in a separate, smaller
# structure, capped by net.ipv4.tcp_max_tw_buckets.
# Usage: sh churn.sh [SECS] [MAX-SOCKETS...]   (default 10, 1024 65536)
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=${BIN:-../rnet/target/release}
SECS=${1:-10}; [ $# -eq 0 ] || shift
[ $# -gt 0 ] || set -- 1024 65536
sh mkwww.sh www >/dev/null
sh ../lab/tap-up.sh >/dev/null
echo "kernel: tcp_max_tw_buckets $(sysctl -n net.ipv4.tcp_max_tw_buckets)," \
  "ip_local_port_range $(sysctl -n net.ipv4.ip_local_port_range | tr '\t' -)"
for m in "$@"; do
  echo "== rginx, max_sockets $m: wrk -t2 -c10 -d${SECS}s, Connection: close"
  taskset -c 1 $BIN/rginx -c rginx.conf --stats --max-sockets "$m" \
    -w $((SECS + 3)) > $OUT/churn-$m.txt 2>&1 &
  RG=$!
  sleep 1
  taskset -c 0 wrk -t2 -c10 -d${SECS}s --latency -H "Connection: close" \
    http://10.0.0.2/small.txt |
    grep -E "Latency|^ +(50|90|99)%|requests in|Requests/sec|Socket errors"
  wait $RG
  K="^rginx: [0-9]|sockets at exit|executor|passive_opens|listen_|tw_"
  grep -E "$K|syn|retrans|timeouts" \
    $OUT/churn-$m.txt
done

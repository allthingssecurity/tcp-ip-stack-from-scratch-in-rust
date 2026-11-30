#!/bin/sh
# Chapter 16: where rginx's time goes under connection churn, once rnet's
# table holds thousands of TIME-WAIT sockets: perf samples rginx for 5 s
# in the second half of a 20 s wrk run with "Connection: close".
# Usage: sh churn-perf.sh [MAX-SOCKETS]   (default 65536)
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
M=${1:-65536}
sh mkwww.sh www >/dev/null
sh ../lab/tap-up.sh >/dev/null
taskset -c 1 $BIN/rginx -c rginx.conf --stats --max-sockets "$M" -w 24 \
  > $OUT/churn-perf-rginx.txt 2>&1 &
RG=$!
sleep 1
taskset -c 0 wrk -t2 -c10 -d20s -H "Connection: close" \
  http://10.0.0.2/small.txt > $OUT/churn-perf-wrk.txt &
W=$!
sleep 12
sudo perf record -q -F 999 -g -p $RG -o $OUT/churn.perf -- sleep 5 2>/dev/null
wait $W; wait $RG
grep -E "requests in|Requests/sec" $OUT/churn-perf-wrk.txt
grep -E "^rginx: [0-9]|sockets at exit|executor" $OUT/churn-perf-rginx.txt
echo "-- perf: self time by symbol (top 12)"
sudo perf report -i $OUT/churn.perf --no-children --stdio -q \
  --sort symbol 2>/dev/null | grep -E "^ +[0-9]" | head -12
echo "-- perf: time inside (children), rnet's per-turn walks"
sudo perf report -i $OUT/churn.perf --children --stdio -q \
  --sort symbol 2>/dev/null | grep -E "^ +[0-9]" |
  grep -E "tcp_poll|poll_at|tcp_listen_input|Slab|insert" |
  head -12

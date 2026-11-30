#!/bin/sh
# Chapter 16: rginx on tap0 serving 16 KiB and 1 MiB files to 50
# connections (wrk, 10 s each), with rnet's counters: what the tail
# latency looks like when rnet's 256-frame TAP queue is full most of the
# time (warstories-ch16.md, story 3). rginx on CPU 1, wrk on CPU 0.
# Usage: sh bigfiles.sh [SECS]     (BIN=dir picks another rginx build)
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=${BIN:-../rnet/target/release}
SECS=${1:-10}
sh mkwww.sh www >/dev/null
sh ../lab/tap-up.sh >/dev/null
taskset -c 1 $BIN/rginx -c rginx-bench.conf --root www --stats \
  --max-sockets 65536 -w $((2 * SECS + 6)) > $OUT/bigfiles.txt 2>&1 &
RG=$!
sleep 1
for f in 16k.bin 1m.bin; do
  echo "-- wrk -t1 -c50 -d${SECS}s http://10.0.0.2/$f"
  taskset -c 0 wrk -t1 -c50 -d${SECS}s -s report.lua http://10.0.0.2/$f |
    grep -E "^== result|Socket errors|Transfer/sec"
  sleep 1
done
wait $RG
grep -E "^rginx: [0-9]|tcp_(retrans|timeouts|tx_queue_full|fast)|tx_no_room" \
  $OUT/bigfiles.txt
ip -s link show tap0 | sed -n '/RX:/,$p' | tr -s ' ' | paste -sd' '

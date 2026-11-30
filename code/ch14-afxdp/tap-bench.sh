#!/bin/sh
# Chapter 14 measurement, the TAP baseline: recho on tap0 (CPU 0) and
# the client on the same VM, through the kernel's side of the TAP (CPU 1).
# No wire in between, so compare its request rate, not its latency, with
# the runs between two VMs.
# Usage: sh tap-bench.sh [RUNS] [SECS]
set -e
cd "$(dirname "$0")"
RUNS=${1:-5}; SECS=${2:-5}
OUT=out; mkdir -p $OUT
sh ../lab/tap-up.sh >/dev/null
W=$((RUNS * 2 * (SECS + 1) + 5))
taskset -c 0 ../rnet/target/release/recho -q --stats --seed 1 -p 7 -w $W \
  > $OUT/tap-recho.txt &
R=$!
sleep 1
sh bench-client.sh 10.0.0.2:7 "$RUNS" "$SECS"
wait $R
cat $OUT/tap-recho.txt

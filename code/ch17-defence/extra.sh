#!/bin/sh
# Chapter 17: what the instrumentation costs, and whether rnet's heap
# levels off under a long stream of frames.
#  1. the generator (same seed, so the same sessions) on the stack target
#     for 30 s, built three ways: no coverage, inline-8bit-counters,
#     trace-pc-guard; 3 runs each;
#  2. one stack, 2 million generated frames; then 2 million "hostile"
#     ones: sent from the 252 other addresses of the /24, ARP never
#     answered, so every answer waits in the ARP queue.
# Usage: extra.sh OUT CPU
set -u
OUT=$1; CPU=$2
B=$HOME/ch17-bin
mkdir -p "$OUT"
echo "== 1: instrumentation cost, stack target, generator, 30 s"
for r in 1 2 3; do
  for kind in plain inline guard; do
    printf "%s run %s: " $kind $r
    taskset -c "$CPU" $B/rfuzz-$kind gen stack --secs 30 --seed 7 |
      grep "^RESULT" | sed "s/.*execs=\([0-9]*\) eps=\([0-9]*\) edges=\([0-9]*\).*/execs \1 exec\/s \2 edges \3/"
  done
done
echo "== 2: soak"
taskset -c "$CPU" $B/rfuzz-inline soak --n 2000000 --seed 3 \
  --crashes "$OUT/soak-crashes"
taskset -c "$CPU" $B/rfuzz-inline soak --n 2000000 --seed 3 \
  --hostile --crashes "$OUT/soak-crashes"

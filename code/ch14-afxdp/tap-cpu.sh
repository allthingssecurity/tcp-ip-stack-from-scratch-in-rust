#!/bin/sh
# Chapter 14 measurement, TAP, CPU cost: recho on tap0 (CPU 0) under
# time(1) while the client on the same VM (CPU 1) keeps 32 requests in
# flight for 30 s; cpu.sh samples both CPUs from second 5 to 25.
# Usage: sh tap-cpu.sh
set -e
cd "$(dirname "$0")"
mkdir -p out
sh ../lab/tap-up.sh >/dev/null
/usr/bin/time -f "recho: %U s user, %S s system" taskset -c 0 \
  ../rnet/target/release/recho -q --seed 1 -p 7 -w 33 > out/tap-cpu.txt 2>&1 &
sleep 1
sh cpu-bench.sh 10.0.0.2:7
wait
cat out/tap-cpu.txt

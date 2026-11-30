#!/bin/sh
# Chapter 14 measurement, client side, for CPU cost: one 30 s run at
# window 32 while cpu.sh samples this VM from second 5 to 25. Run cpu.sh
# 20 on the server at the same time; the server's busy share divided by
# the request rate is its CPU time per request.
# Usage: sh cpu-bench.sh ADDR:PORT
T=${1:?usage: cpu-bench.sh ADDR:PORT}
D=$(dirname "$0")
taskset -c 1 "$D/udpbench/target/release/udpbench" ping "$T" -w 32 -d 30 \
  > "$D/out/cpu-bench.txt" &
sleep 5
echo "== client CPU"
sh "$D/cpu.sh" 20
wait
cat "$D/out/cpu-bench.txt"

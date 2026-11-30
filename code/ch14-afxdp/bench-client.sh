#!/bin/sh
# Chapter 14 measurement, client side: UDP echo, closed loop, through the
# client's kernel. Window 1 gives the latency of one request at a time;
# window 32 how many requests per second the server answers. Pinned to
# CPU 1 so runs are comparable.
# Usage: sh bench-client.sh ADDR:PORT [RUNS] [SECS]
T=${1:?usage: bench-client.sh ADDR:PORT [RUNS] [SECS]}
RUNS=${2:-3}; SECS=${3:-5}
B=$(dirname "$0")/udpbench/target/release/udpbench
for w in 1 32; do
  for i in $(seq "$RUNS"); do
    echo "== window $w, run $i"
    taskset -c 1 "$B" ping "$T" -w "$w" -d "$SECS"
    sleep 1
  done
done

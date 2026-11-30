#!/bin/sh
# Chapter 14 measurement, client side: two servers on the same VM, run
# alternately (A, B, A, B, ...), so that both see the same network. The
# round trip between two VMs drifts by tens of microseconds over minutes,
# more than the difference between the servers; back-to-back pairs
# cancel the drift.
# Usage: sh ab-client.sh A-ADDR:PORT B-ADDR:PORT [ROUNDS] [SECS] [WINDOW]
A=${1:?usage: ab-client.sh A B [ROUNDS] [SECS] [WINDOW]}; B=${2:?B}
ROUNDS=${3:-10}; SECS=${4:-3}; W=${5:-1}
U=$(dirname "$0")/udpbench/target/release/udpbench
for i in $(seq "$ROUNDS"); do
  for t in "$A" "$B"; do
    printf "round %2s %-16s " "$i" "$t"
    taskset -c 1 "$U" ping "$t" -w "$W" -d "$SECS" | tail -1 |
      sed 's/^udpbench: //'
  done
done

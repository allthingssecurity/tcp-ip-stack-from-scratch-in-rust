#!/bin/sh
# Does the kernel ignore rnet's first ARP request right after nat-up.sh?
# Ten rounds of: NAT off, NAT on, one ping to 10.0.0.1 from a fresh rnet
# (whose ARP cache is empty), printing the round-trip time.
set -e
cd "$(dirname "$0")"
BIN=../rnet/target/release
sh ../lab/tap-up.sh >/dev/null
for i in $(seq 1 10); do
  sh ./nat-down.sh >/dev/null
  sleep 1
  sh ./nat-up.sh >/dev/null
  printf 'with nat-up %2d: ' $i
  $BIN/rping --seed $i -c 1 -W 3 10.0.0.1 | grep -o "time=.*" || echo none
done
for i in $(seq 1 10); do
  printf 'without      %2d: ' $i
  $BIN/rping --seed $i -c 1 -W 3 10.0.0.1 | grep -o "time=.*" || echo none
  sleep 1
done
sh ./nat-down.sh >/dev/null

#!/bin/sh
# How long after rnet attaches to tap0 can the kernel send to it? Each
# round detaches (rping exits), waits GAP seconds, attaches again, and
# prints when /sys says the carrier is up, when the kernel's operstate
# follows, and the round-trip time of rnet's first ping to 10.0.0.1.
set -e
cd "$(dirname "$0")"
BIN=../rnet/target/release
sh ../lab/tap-up.sh >/dev/null
ms() { date +%s%3N; }
for gap in ${GAPS:-0.2 0.2 0.2 1.5 1.5 1.5 0.9 0.9 0.9 1.0 1.0 1.0}; do
  sleep $gap
  drop0=$(cat /sys/class/net/tap0/statistics/tx_dropped)
  t0=$(ms)
  $BIN/rping --seed 1 -c 1 -W 3 10.0.0.1 > /tmp/carrier-rping.txt &
  pid=$!
  up=""; oper=""
  # Until the kernel says up, or rping is done (it may finish first).
  while [ -z "$oper" ] && kill -0 $pid 2>/dev/null; do
    [ -z "$up" ] && [ "$(cat /sys/class/net/tap0/carrier 2>/dev/null)" = 1 ] && up=$(( $(ms) - t0 ))
    [ "$(cat /sys/class/net/tap0/operstate)" = up ] && oper=$(( $(ms) - t0 ))
    sleep 0.01
  done
  wait
  drop1=$(cat /sys/class/net/tap0/statistics/tx_dropped)
  printf 'gap %ss: carrier %4s ms, operstate up %4s ms, tx_dropped +%s, %s\n' \
    $gap "$up" "$oper" $((drop1 - drop0)) \
    "$(grep -o 'time=.*' /tmp/carrier-rping.txt || echo 'no reply')"
done

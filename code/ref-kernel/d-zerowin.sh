#!/bin/sh
# Reference d: the receiver stops reading for 15 s while the sender pushes
# 1 MB; the window closes, the sender probes, the window opens again.
. "$(dirname "$0")/netns.sh"
ns_up
cap d-zerowin a va 128 tcp
ip netns exec b $TOOL serve 5006 stall 15 &
SRV=$!
sleep 0.5
say ip netns exec a reftool.py connect $B 5006 send 1000000
ip netns exec a $TOOL connect $B 5006 send 1000000 &
CLI=$!
for t in 2 6 12; do
  sleep $((t - ${last:-0}))
  last=$t
  echo
  echo "== ${t} s after connect"
  for n in a b; do
    say ip netns exec $n ss -tinom
    ip netns exec $n ss -tinom
  done
done
wait $CLI
wait $SRV
cap_stop
show d-zerowin
ns_down

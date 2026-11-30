#!/bin/sh
# Reference c: write-write-read against a kernel server, with Nagle on
# (the default) and with TCP_NODELAY. The server answers each 100-byte
# request with 100 bytes (server side has TCP_NODELAY in both runs).
. "$(dirname "$0")/netns.sh"
ns_up
for mode in nagle nodelay; do
  flag=
  [ $mode = nodelay ] && flag=--nodelay
  cap c-$mode a va 0 tcp
  ip netns exec b $TOOL serve 5005 reply 100 &
  SRV=$!
  sleep 0.5
  say ip netns exec a reftool.py connect $B 5005 wwr 20 $flag
  ip netns exec a $TOOL connect $B 5005 wwr 20 $flag
  wait $SRV
  cap_stop
  show c-$mode
done
ns_down

#!/bin/sh
# Reference e: closing. e1 an orderly close (the client closes first) and
# how long ss shows TIME-WAIT; e2 a half-close; e3 close() with unread
# data; e4 SO_LINGER {1, 0}.
. "$(dirname "$0")/netns.sh"
ns_up
ip netns exec a sysctl net.ipv4.tcp_fin_timeout net.ipv4.tcp_tw_reuse \
  net.ipv4.tcp_max_tw_buckets

echo; echo "== e1: orderly close, client first"
cap e-fin a va 0 tcp
ip netns exec b $TOOL serve 5007 echo &
SRV=$!
sleep 0.5
say ip netns exec a reftool.py connect $B 5007 hold 0.2
ip netns exec a $TOOL connect $B 5007 hold 0.2
T0=$(date +%s.%N)
wait $SRV
cap_stop
show e-fin
say "ip netns exec a ss -tino state time-wait, every second until it is gone"
while :; do
  el=$(awk "BEGIN { print $(date +%s.%N) - $T0 }")
  line=$(ip netns exec a ss -tino state time-wait | tail -n +2 | tr -s " ")
  if [ -z "$line" ]; then
    printf "+%.1f s: no TIME-WAIT socket left\n" "$el"
    break
  fi
  printf "+%.1f s: %s\n" "$el" "$line"
  sleep 1
done

echo; echo "== e2: half-close"
cap e-halfclose a va 0 tcp
ip netns exec b $TOOL serve 5008 halfclose 1 &
SRV=$!
sleep 0.5
say ip netns exec a reftool.py connect $B 5008 halfclose 1 --ss=a,b
ip netns exec a $TOOL connect $B 5008 halfclose 1 --ss=a,b
wait $SRV
cap_stop
show e-halfclose
ip netns exec a ss -tino state time-wait | tail -n +2

echo; echo "== e3: server close() with unread data"
cap e-unread a va 0 tcp
ip netns exec b $TOOL serve 5010 unread 0.5 &
SRV=$!
sleep 0.5
say ip netns exec a reftool.py connect $B 5010 readreset
ip netns exec a $TOOL connect $B 5010 readreset
wait $SRV
cap_stop
show e-unread

echo; echo "== e4: client SO_LINGER {1, 0} then close()"
cap e-linger0 a va 0 tcp
ip netns exec b $TOOL serve 5011 sink &
SRV=$!
sleep 0.5
say ip netns exec a reftool.py connect $B 5011 linger0
ip netns exec a $TOOL connect $B 5011 linger0
wait $SRV
cap_stop
show e-linger0
nstat_show a b
ns_down

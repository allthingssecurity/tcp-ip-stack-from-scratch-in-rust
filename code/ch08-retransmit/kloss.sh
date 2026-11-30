#!/bin/sh
# kloss.sh LOSS SACK: the kernel's stack on both ends (two namespaces,
# code/ref-kernel/netns.sh) moves 2 MB through netem with 10 ms of delay
# and LOSS percent loss, with net.ipv4.tcp_sack = SACK on both ends.
# Prints one line: time, retransmissions, timeouts. Run with sudo.
. "$(dirname "$0")/../ref-kernel/netns.sh"
# netns.sh finds reftool.py next to $0, which is this script.
TOOL="python3 $(cd "$(dirname "$0")/../ref-kernel" && pwd)/reftool.py"
ns_up
for n in a b; do ip netns exec $n sysctl -qw net.ipv4.tcp_sack=$2; done
netem_in delay 10ms loss "$1"% limit 10000 > /dev/null
nstat_reset
ip netns exec b $TOOL serve 5001 sink > "$OUT/kl-srv.txt" 2>&1 &
SRV=$!
sleep 0.5
ip netns exec a $TOOL connect $B 5001 send 2000000 > /dev/null 2>&1
wait $SRV
T=$(grep "server: EOF" "$OUT/kl-srv.txt" | sed -E 's/.* in ([0-9.]+) s/\1/')
C=$(NSTAT_HISTORY=$OUT/nstat-a ip netns exec a nstat -z TcpRetransSegs \
  TcpExtTCPTimeouts | awk '/TcpRetransSegs/ {r=$2} /Timeouts/ {t=$2}
  END {print r, "retransmissions,", t, "timeouts"}')
D=$(tc -n b -s qdisc show dev ifb0 | grep -o "dropped [0-9]*")
echo "kernel, sack=$2, loss $1%: $T s, $C, netem $D"
ns_down

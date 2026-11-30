#!/bin/sh
# paws-kernel.sh TS: paws.py between two kernels (code/ref-kernel/netns.sh),
# with net.ipv4.tcp_timestamps = TS on both ends. Run with sudo.
. "$(dirname "$0")/../ref-kernel/netns.sh"
K="python3 $(cd "$(dirname "$0")/../ch11-congestion" && pwd)/ktool.py"
P="python3 $(cd "$(dirname "$0")" && pwd)/paws.py"
ns_up
for n in a b; do ip netns exec $n sysctl -qw net.ipv4.tcp_timestamps=$1; done
nstat_reset
ip netns exec b $K cat 5004 > "$OUT/paws-cat.txt" 2>&1 &
SRV=$!
sleep 0.5
ip netns exec a $P va $B 5004
wait $SRV
cat "$OUT/paws-cat.txt"
NSTAT_HISTORY=$OUT/nstat-b ip netns exec b nstat 2>/dev/null |
  grep -E "PAWS|OutOfWindow|DelayedACKLost" || echo "(no PAWS counter moved)"
ns_down

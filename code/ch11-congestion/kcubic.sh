#!/bin/sh
# kcubic.sh SECS NETEM-ARGS..: the kernel's CUBIC between two namespaces
# (code/ref-kernel/netns.sh), netem on the receiver's ingress, the same
# place lossy.sh puts it for rnet's segments; the sender's window from
# the tcp:tcp_probe tracepoint goes to $OUT/cwnd-kernel-cubic.log.
# Run with sudo.
. "$(dirname "$0")/../ref-kernel/netns.sh"
SECS=$1; shift
HERE=$(cd "$(dirname "$0")" && pwd)
K="python3 $HERE/ktool.py"
ns_up
netem_in "$@"
bpftrace "$HERE/kcwnd.bt" > "$OUT/cwnd-kernel-cubic.log" 2>&1 &
BT=$!
sleep 3
ip netns exec b $K sink 5005 > "$OUT/kcubic-sink.txt" 2>&1 &
SRV=$!
sleep 0.5
ip netns exec a $K send $B 5005 "$SECS" cubic
wait $SRV
kill -INT $BT; wait $BT || true
grep "^sink:" "$OUT/kcubic-sink.txt" | grep -v listening
echo "$(grep -c '^[0-9]' "$OUT/cwnd-kernel-cubic.log") tcp_probe lines"
netem_stats
ns_down

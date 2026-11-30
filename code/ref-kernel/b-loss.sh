#!/bin/sh
# Reference b: a bulk transfer a -> b (2 MB) through netem with 10 ms of
# delay and LOSS percent random loss on the a -> b direction.
# Usage: sudo ./b-loss.sh LOSS   (1 and 5 in the book)
. "$(dirname "$0")/netns.sh"
LOSS=${1:?usage: b-loss.sh LOSS}
N=loss$LOSS
ns_up
netem_in delay 10ms loss "$LOSS%" limit 10000
ip netns exec a sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_recovery \
  net.ipv4.tcp_early_retrans net.ipv4.tcp_sack net.ipv4.tcp_timestamps
nstat_reset
cap b-$N-sent a va 128 tcp
cap b-$N-recv b ifb0 128 tcp
ip netns exec b $TOOL serve 5004 sink &
SRV=$!
sleep 0.5
# ss on the sender every 100 ms while the transfer runs.
( sleep 0.2; while kill -0 $SRV 2>/dev/null; do
    echo "[ss $(date +%s.%N | cut -c1-14)]"
    ip netns exec a ss -tino dst $B:5004 | tail -n +2
    sleep 0.1
  done ) > "$OUT/b-$N-ss.txt" &
SSL=$!
say ip netns exec a reftool.py connect $B 5004 send 2000000 --ss=a
ip netns exec a $TOOL connect $B 5004 send 2000000 --ss=a
wait $SRV
wait $SSL || true
cap_stop
netem_stats
nstat_show a b
say "ss -tino on the sender, every 100 ms"
cat "$OUT/b-$N-ss.txt"
say "segments netem dropped (sent on va, never seen on ifb0)"
tcpdump -n -tt -S -r "$OUT/b-$N-sent.pcap" 2>/dev/null > "$OUT/b-$N-sent.S"
tcpdump -n -tt -S -r "$OUT/b-$N-recv.pcap" 2>/dev/null > "$OUT/b-$N-recv.S"
$TOOL lost "$OUT/b-$N-sent.S" "$OUT/b-$N-recv.S"
say tshark -r b-$N-sent.pcap -Y "tcp.analysis.retransmission or tcp.analysis.fast_retransmission"
tshark -r "$OUT/b-$N-sent.pcap" -o tcp.relative_sequence_numbers:TRUE \
  -Y "tcp.analysis.retransmission or tcp.analysis.fast_retransmission" \
  -T fields -e frame.time_epoch -e tcp.seq -e tcp.len \
  -e tcp.analysis.fast_retransmission -e tcp.analysis.rto -e tcp.analysis.rto_frame \
  -E header=y 2>&1 | grep -v "Running as user"
show b-$N-sent
ns_down

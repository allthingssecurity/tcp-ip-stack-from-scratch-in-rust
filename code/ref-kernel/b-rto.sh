#!/bin/sh
# Reference b3: retransmission timeouts. A 3 MB transfer a -> b through
# netem (10 ms delay, 20 Mbit/s); 0.5 s in, b's ingress drops every TCP
# segment for 3 s, so nothing a sends is acknowledged and only the RTO
# timer can recover: its first value, then the doubling.
. "$(dirname "$0")/netns.sh"
ns_up
netem_in delay 10ms rate 20mbit limit 10000
cap b-rto a va 128 tcp
ip netns exec b $TOOL serve 5013 sink &
SRV=$!
sleep 0.5
( sleep 0.3; while kill -0 $SRV 2>/dev/null; do
    echo "[ss $(date +%s.%N | cut -c1-14)]"
    ip netns exec a ss -tino dst $B:5013 | tail -n +2
    sleep 0.1
  done ) > "$OUT/b-rto-ss.txt" &
SSL=$!
say ip netns exec a reftool.py connect $B 5013 send 3000000
ip netns exec a $TOOL connect $B 5013 send 3000000 &
CLI=$!
sleep 0.5
echo "[blackout starts $(date +%s.%N | cut -c1-14)]"
tc -n b filter add dev vb parent ffff: pref 1 protocol ip flower \
  ip_proto tcp action drop
sleep 3
tc -n b -s filter show dev vb parent ffff: pref 1 | grep Sent
tc -n b filter del dev vb parent ffff: pref 1
echo "[blackout ends $(date +%s.%N | cut -c1-14)]"
wait $CLI
wait $SRV
wait $SSL || true
cap_stop
nstat_show a
say "ss -tino on the sender, every 100 ms"
cat "$OUT/b-rto-ss.txt"
say tshark -r b-rto.pcap -Y "tcp.analysis.retransmission"
tshark -r "$OUT/b-rto.pcap" -Y "tcp.analysis.retransmission" \
  -T fields -e frame.number -e frame.time_epoch -e tcp.seq -e tcp.len \
  -e tcp.analysis.rto -e tcp.analysis.rto_frame \
  -E header=y 2>&1 | grep -v "Running as user"
show b-rto
ns_down

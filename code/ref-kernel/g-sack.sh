#!/bin/sh
# Reference g: four segments lost in one window, recovered with SACK and
# then with net.ipv4.tcp_sack=0 on both ends. 10 ms delay on a -> b; an
# nftables rule in b drops data segments number 40, 42, 44 and 46 of the
# connection (counting from 0, every data segment a sends, retransmissions
# included), so both runs lose the same segments.
. "$(dirname "$0")/netns.sh"
for sack in 1 0; do
  N=sack$sack
  ns_up
  for n in a b; do ip netns exec $n sysctl -qw net.ipv4.tcp_sack=$sack; done
  ip netns exec a sysctl net.ipv4.tcp_sack net.ipv4.tcp_recovery \
    net.ipv4.tcp_early_retrans net.ipv4.tcp_congestion_control
  netem_in delay 10ms limit 10000
  ip netns exec b nft add table ip lossy
  ip netns exec b nft add chain ip lossy pre \
    "{ type filter hook prerouting priority -300; }"
  ip netns exec b nft add rule ip lossy pre ip saddr $A tcp dport 5012 \
    ip length gt 100 numgen inc mod 100000 "{ 40, 42, 44, 46 }" counter drop
  nstat_reset
  cap g-$N a va 128 tcp
  ip netns exec b $TOOL serve 5012 sink &
  SRV=$!
  sleep 0.5
  say ip netns exec a reftool.py connect $B 5012 send 300000
  ip netns exec a $TOOL connect $B 5012 send 300000
  wait $SRV
  cap_stop
  say ip netns exec b nft list ruleset
  ip netns exec b nft list ruleset
  nstat_show a
  say tshark -r g-$N.pcap -Y "tcp.analysis.retransmission or tcp.analysis.fast_retransmission"
  tshark -r "$OUT/g-$N.pcap" \
    -Y "tcp.analysis.retransmission or tcp.analysis.fast_retransmission" \
    -T fields -e frame.number -e frame.time_epoch -e tcp.seq -e tcp.len \
    -e tcp.analysis.fast_retransmission -e tcp.analysis.rto -e tcp.analysis.rto_frame \
    -E header=y 2>&1 | grep -v "Running as user"
  show g-$N
  ns_down
done

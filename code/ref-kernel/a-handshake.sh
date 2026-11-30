#!/bin/sh
# Reference a1: a three-way handshake between two kernel stacks, the
# options each side offers, 5 bytes each way, and an orderly close.
. "$(dirname "$0")/netns.sh"
ns_up
cap a-handshake a va 0 tcp
ip netns exec b $TOOL serve 5001 echo &
SRV=$!
sleep 0.5
say ip netns exec a reftool.py connect $B 5001 hold 1 --ss=a,b
ip netns exec a $TOOL connect $B 5001 hold 1 --ss=a,b
wait $SRV
cap_stop
show a-handshake
say tcpdump -n -tt -v -r a-handshake.pcap "(the SYN and SYN-ACK in full)"
tcpdump -n -tt -v -c 2 -r "$OUT/a-handshake.pcap" 2>/dev/null
ns_down

#!/bin/sh
# Chapter 1: one HTTP request from curl to nginx through the kernel's
# stack, as tcpdump sees it, and what ss says about a connection.
. "$(dirname "$0")/lab.sh"
up
say nginx -v
nginx -v 2>&1
say curl --version
curl --version | head -1

tcpdump -n -s 0 -i vr -w $OUT/curl.pcap tcp port 80 2>$OUT/tcpdump.err &
CAP=$!
sleep 1
say ip netns exec c curl -s -o /dev/null http://$SRV/
ip netns exec c curl -s -o /dev/null -w \
  "HTTP %{http_code}, %{size_download} bytes, connect %{time_connect} s, total %{time_total} s\n" \
  http://$SRV/
say ip netns exec c ss -tano state time-wait
ip netns exec c ss -tano state time-wait
say ss -tano state time-wait "( sport = :80 )"
ss -tano state time-wait "( sport = :80 )"
sleep 1
kill -INT $CAP
wait $CAP || true
chmod 644 $OUT/curl.pcap
say tcpdump -n -tt -r curl.pcap
tcpdump -n -tt -r $OUT/curl.pcap 2>/dev/null
say tcpdump -n -tt -A -r curl.pcap "tcp[tcpflags] & tcp-push != 0"
tcpdump -n -tt -A -r $OUT/curl.pcap "tcp[tcpflags] & tcp-push != 0" 2>/dev/null

say ip netns exec c curl --limit-rate 1M http://$SRV/4m.bin "(and ss -tino after 2 s)"
ip netns exec c curl -s -o /dev/null --limit-rate 1M http://$SRV/4m.bin &
CURL=$!
sleep 2
say ss -tino "( sport = :80 )"
ss -tino "( sport = :80 )"
say ip netns exec c ss -tino "( dport = :80 )"
ip netns exec c ss -tino "( dport = :80 )"
say ip netns exec c ss -tin "( dport = :80 )" "(without -o: no ts, no sack)"
ip netns exec c ss -tin "( dport = :80 )"
wait $CURL
say ethtool -k vr
ethtool -k vr | grep -E "segmentation-offload|receive-offload|checksumming"
down

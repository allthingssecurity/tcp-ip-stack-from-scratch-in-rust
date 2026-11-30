#!/bin/sh
# Reference a3: a SYN nobody answers. b's ingress drops TCP to port 5002,
# so a's kernel retransmits the SYN until tcp_syn_retries runs out.
. "$(dirname "$0")/netns.sh"
ns_up
for k in tcp_syn_retries tcp_syn_linear_timeouts tcp_synack_retries; do
  ip netns exec a sysctl net.ipv4.$k
done
run tc -n b qdisc add dev vb handle ffff: ingress
run tc -n b filter add dev vb parent ffff: protocol ip flower \
  ip_proto tcp dst_port 5002 action drop
cap a-synretry a va 0 tcp
say ip netns exec a reftool.py connect $B 5002 syn
ip netns exec a $TOOL connect $B 5002 syn
cap_stop
show a-synretry
say "gaps between SYNs (from the capture)"
tcpdump -n -tt -r "$OUT/a-synretry.pcap" 2>/dev/null | awk '
  { t = $1 + 0; if (n == 0) t0 = t; else gap = t - prev
    printf "SYN %d at +%.3f s", n, t - t0
    if (n > 0) printf ", %.3f s after the previous one", gap
    printf "\n"; prev = t; n++ }'
say tc -n b -s filter show dev vb ingress
tc -n b -s filter show dev vb ingress | grep -E "flower|dst_port|Sent"
ns_down

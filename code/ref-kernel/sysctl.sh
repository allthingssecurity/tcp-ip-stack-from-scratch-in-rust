#!/bin/sh
# The kernel's TCP settings, in full: in a fresh network namespace (where
# every reference capture runs) and how the root namespace differs.
. "$(dirname "$0")/netns.sh"
# The fast open key is a per-boot secret; print its shape only.
hide() { sed -E "s/(tcp_fastopen_key = ).*[1-9a-f].*/\1(a random key, not shown)/"; }
ip netns del s 2>/dev/null || true
ip netns add s
say uname -r
uname -r
say ip netns exec s sysctl -a --pattern "^net.ipv4.tcp_"
ip netns exec s sysctl -a --pattern "^net.ipv4.tcp_" 2>/dev/null | hide |
  tee "$OUT/sysctl-ns.txt"
sysctl -a --pattern "^net.ipv4.tcp_" 2>/dev/null | hide > "$OUT/sysctl-root.txt"
say diff fresh-netns root-netns
diff "$OUT/sysctl-ns.txt" "$OUT/sysctl-root.txt" || true
say "other settings that matter (net.core.* from the root namespace)"
ip netns exec s sysctl net.ipv4.ip_local_port_range net.core.somaxconn
sysctl net.core.default_qdisc net.core.rmem_default net.core.rmem_max \
  net.core.wmem_default net.core.wmem_max
ip netns del s
say ethtool -k va "(a fresh veth, before netns.sh turns these off)"
ip link add va type veth peer name vb
ethtool -k va | grep -E "segmentation-offload|receive-offload|checksumming"
ip link del va
say free -m
free -m | head -2

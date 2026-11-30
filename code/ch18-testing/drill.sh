#!/bin/sh
# Chapter 18: every script in rnet/tests/scripts against rnet (virtual
# time) and against the kernel's stack through tap0. For the kernel run
# the sysctls each script needs are set first (rdrill sysctls) and put
# back to Linux's defaults afterwards; the peer gets its own port per
# script, so a kernel socket left from one script never meets the next.
# Usage: sh drill.sh [SCRIPT...]     (needs tap0: sh tap-up.sh)
set -u
cd "$(dirname "$0")"
R=$HOME/code/rnet
D=$R/target/release/rdrill
[ $# -gt 0 ] || set -- $R/tests/scripts/*.pkt
sudo ip neigh replace 10.0.0.2 lladdr 02:00:00:00:00:02 dev tap0 nud permanent
defaults="net.ipv4.tcp_sack=1 net.ipv4.tcp_timestamps=1 \
net.ipv4.tcp_window_scaling=1 net.ipv4.tcp_congestion_control=cubic"
port=41000
for s in "$@"; do
  echo "######## $(basename "$s")"
  $D --peer-port $port "$s"
  sudo sysctl -qw $($D sysctls "$s")
  $D --target linux --peer-port $port "$s"
  sudo sysctl -qw $defaults
  port=$((port + 1))
  sleep 0.2
done

#!/bin/sh
# Probe item 4: which AF_XDP bind modes does this NIC's driver accept?
# Tries zero-copy and copy with 2048- and 4096-byte frames on queue 0,
# first with no XDP program, then with `steer` attached in native mode,
# then (copy only) in generic mode. Run with nohup and sudo: gve resets
# the NIC when XDP or a zero-copy socket is set up.
# Usage: sudo sh bind-matrix.sh [IFACE] [XSKDIR]
IF=${1:-ens4}
BIN=${2:-$(dirname "$0")}/target/release/xsk
echo "== $(ethtool -i $IF | head -1), queues: $(ethtool -l $IF | awk '/^RX:/{r=$2} /^TX:/{t=$2} /^Combined:/{c=$2} END{print "rx " r " tx " t " combined " c " (current)"}')"
dmesg -C
for xdp in none native skb; do
  for mode in zc copy; do
    for frame in 2048 4096; do
      [ $xdp = skb ] && [ $mode = zc ] && continue
      printf "%-7s " "$xdp"
      timeout 20 $BIN $IF 0 10.255.255.254 $mode $xdp 1 $frame 2>&1 | grep -v "^received" | tr '\n' ' '
      echo
      sleep 2
    done
  done
done
echo "== dmesg"
dmesg | sed 's/^\[[ 0-9.]*\] //'
echo "== xdp left on $IF: $(ip -d link show $IF | grep -c prog/xdp)"
echo DONE

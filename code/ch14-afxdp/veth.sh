#!/bin/sh
# AF_XDP without the cloud: rnet owns 10.14.0.2 on one end of a veth
# pair (xv0, root namespace, no address for the kernel), the kernel's
# stack is 10.14.0.1 in namespace xpeer on the other end (xv1). The XDP
# program runs in the veth driver (native); veth has no zero-copy, so
# the socket is in copy mode. As on Google Cloud, nobody answers ARP for
# rnet (the XDP program gives ARP to the kernel, which has no address on
# xv0): each side is told the other's MAC.
# Usage: sudo sh veth.sh [zc|copy]   (zc shows the refusal)
set -e
cd "$(dirname "$0")"
MODE=${1:-copy}
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
XDP=../rnet/xdp/loader/target/release/rnet-xdp
ME=02:00:00:00:0e:02; PEER=02:00:00:00:0e:01
cleanup() {
  pkill -INT -x tcpdump 2>/dev/null || true
  chown -R "${SUDO_USER:-root}" $OUT
  $XDP detach xv0 >/dev/null 2>&1 || true
  ip link del xv0 2>/dev/null || true
  ip netns del xpeer 2>/dev/null || true
}
cleanup
trap cleanup EXIT
ip netns add xpeer
ip link add xv0 address $ME type veth peer name xv1 address $PEER netns xpeer
sysctl -qw net.ipv6.conf.xv0.disable_ipv6=1
ip netns exec xpeer sysctl -qw net.ipv6.conf.xv1.disable_ipv6=1
ip link set xv0 up
ip -n xpeer addr add 10.14.0.1/24 dev xv1
ip -n xpeer link set xv1 up
ip -n xpeer neigh replace 10.14.0.2 lladdr $ME dev xv1 nud permanent
# veth leaves the UDP checksum to "the NIC" (CHECKSUM_PARTIAL), and there
# is no NIC: the frames reach XDP with only the pseudo-header summed, and
# rnet drops them as udp_bad. A real NIC, or this, fills it in.
# TXCSUM=on keeps the offload, to see it happen.
[ "${TXCSUM:-off}" = on ] || ip netns exec xpeer ethtool -K xv1 tx off >/dev/null
RNET="--dev xsk:xv0:0:$MODE --ip 10.14.0.2 --prefix 32 --gw 10.14.0.1
  --gw-mac $PEER --mac $ME --mtu 1500"
ip netns exec xpeer tcpdump -n -tt -i xv1 -w $OUT/ch14-veth.pcap \
  2>/dev/null &
$XDP attach xv0 10.14.0.2 native
sleep 1
if [ "$MODE" = zc ]; then
  $BIN/rping -w 1 $RNET || echo "rping exit status $?"
  exit 0
fi

echo "== 1: rping answers the peer's ping"
$BIN/rping -v --stats --seed 1 -w 2 $RNET > $OUT/veth-rping.txt 2>&1 &
R=$!
sleep 0.5
ip netns exec xpeer ping -c 3 -i 0.2 10.14.0.2
wait $R || echo "rping exit status $?"
cat $OUT/veth-rping.txt
echo "== rping pings the peer"
$BIN/rping --seed 3 -c 2 -I 200 10.14.0.1 $RNET

echo "== 2: recho"
$BIN/recho -v --stats --seed 2 -p 7 -w 3 $RNET > $OUT/veth-recho.txt 2>&1 &
R=$!
sleep 1
echo hello | ip netns exec xpeer nc -u -w 1 10.14.0.2 7
head -c 1400 /dev/zero | tr '\0' x |
  ip netns exec xpeer nc -u -w 1 10.14.0.2 7 | wc -c
wait $R || echo "recho exit status $?"
cat $OUT/veth-recho.txt

echo "== 3: the XDP program's counters"
$XDP status xv0
$XDP detach xv0
sleep 1
pkill -INT -x tcpdump || true
sleep 1
echo "== tcpdump -n -tt -r ch14-veth.pcap (on xv1, the peer's side)"
tcpdump -n -tt ${VV:+-vv} -r $OUT/ch14-veth.pcap 2>/dev/null

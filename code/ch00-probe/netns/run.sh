#!/bin/sh
# Probe item 2 (second half): two-ended setups with network namespaces.
#  A. a TAP device inside a namespace: tap-read runs in the namespace as the
#     normal user, the kernel's stack of that namespace is the peer;
#  B. tap-read attaches in the root namespace, then the device moves into a
#     namespace (the fd keeps working, the peer stack is now isolated);
#  C. a veth pair between two namespaces (kernel to kernel), as the baseline.
cd "$(dirname "$0")"
ME=$(id -un)
BIN=../target/release/tap-read
(cd ../tap-read && cargo build -q --release)
for n in peer a b; do sudo ip netns del $n 2>/dev/null; done
sudo ip link del tap1 2>/dev/null; sudo ip link del tap2 2>/dev/null

echo "== A: TAP inside namespace 'peer'"
sudo ip netns add peer
sudo ip -n peer tuntap add dev tap1 mode tap user "$ME"
sudo ip -n peer link set tap1 address 02:00:00:00:01:01
sudo ip netns exec peer sysctl -qw net.ipv6.conf.tap1.disable_ipv6=1
sudo ip -n peer addr add 10.0.1.1/24 dev tap1
sudo ip -n peer link set tap1 up
sudo ip netns exec peer setpriv --reuid="$ME" --regid="$ME" --init-groups \
  $BIN tap1 2 > /tmp/nsA.out &
sleep 1
sudo ip netns exec peer ping -c 2 -W 1 10.0.1.2 >/dev/null
wait; cat /tmp/nsA.out
echo "-- root namespace does not see tap1:"; ip link show tap1 2>&1 | head -1

echo "== B: attach in root namespace, then move tap2 into namespace 'a'"
sudo ip netns add a
sudo ip tuntap add dev tap2 mode tap user "$ME"
sudo ip link set tap2 address 02:00:00:00:02:01
$BIN tap2 2 > /tmp/nsB.out &
sleep 1
sudo ip link set tap2 netns a
sudo ip netns exec a sysctl -qw net.ipv6.conf.tap2.disable_ipv6=1
sudo ip -n a addr add 10.0.2.1/24 dev tap2
sudo ip -n a link set tap2 up
sudo ip netns exec a ping -c 2 -W 1 10.0.2.2 >/dev/null
wait; cat /tmp/nsB.out

echo "== C: veth pair a <-> b"
sudo ip netns add b
sudo ip link add va netns a type veth peer name vb netns b
sudo ip -n a addr add 10.0.3.1/24 dev va; sudo ip -n a link set va up
sudo ip -n b addr add 10.0.3.2/24 dev vb; sudo ip -n b link set vb up
sudo ip -n a link set lo up; sudo ip -n b link set lo up
sudo ip netns exec a ping -c 3 10.0.3.2 | tail -2
for n in peer a b; do sudo ip netns del $n; done
echo "namespaces left: $(ip netns list | wc -l)"

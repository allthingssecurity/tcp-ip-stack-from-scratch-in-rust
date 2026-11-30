#!/bin/sh
# Probe item 2: create tap0 owned by the current user, give the kernel's
# side 10.0.0.1/24, attach tap-read (no root) and make the kernel ARP for
# 10.0.0.2 with ping.
set -e
cd "$(dirname "$0")"
cargo build -q --release
BIN=../target/release/tap-read
ip link show tap0 >/dev/null 2>&1 || sudo ip tuntap add dev tap0 mode tap user "$(id -un)"
sudo ip addr replace 10.0.0.1/24 dev tap0
sudo ip link set tap0 up
echo "== before attach"; ip -d link show tap0 | sed -n '1,3p'
$BIN tap0 8 > /tmp/tap-read.out &
sleep 1
echo "== while attached"; ip link show tap0 | head -1
echo "== ping -c 3 10.0.0.2"
ping -c 3 -W 1 10.0.0.2 || true
sleep 3
kill %1 2>/dev/null || true
echo "== tap-read output"; cat /tmp/tap-read.out
echo "== ip neigh show dev tap0"; ip neigh show dev tap0

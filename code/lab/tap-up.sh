#!/bin/sh
# Runs inside the lab VM: create the TAP device rnet talks through, owned by
# you so rnet needs no root. The kernel's side gets 10.0.0.1/24; rnet will be
# 10.0.0.2. udev gives a new device its own "persistent" MAC a moment after
# it appears (MACAddressPolicy=persistent), so we wait for udev to finish
# and only then set a MAC that is easy to read; IPv6 is off so captures show
# only what we send (the kernel otherwise sends MLD and neighbour
# solicitations the moment the link is up).
# Usage: sh tap-up.sh [NAME] [KERNEL-ADDR/LEN]     (default: tap0 10.0.0.1/24)
# Remove it with: sudo ip link del tap0
set -e
TAP=${1:-tap0}; ADDR=${2:-10.0.0.1/24}
ip link show "$TAP" >/dev/null 2>&1 ||
  sudo ip tuntap add dev "$TAP" mode tap user "${SUDO_USER:-$(id -un)}"
udevadm settle
sudo ip link set "$TAP" address 02:00:00:00:00:01
sudo sysctl -qw "net.ipv6.conf.$TAP.disable_ipv6=1"
sudo ip addr replace "$ADDR" dev "$TAP"
sudo ip link set "$TAP" up
# Chapters 8, 11 and 12 limit tap0 to one segment per packet and turn
# offloads off for netem; a reused device starts again from the defaults.
sudo ip link set dev "$TAP" gso_max_segs 65535
sudo ethtool -K "$TAP" gso on gro on 2>/dev/null || true
ip -d link show "$TAP" | grep -o -e "link/ether [^ ]*" -e "tun type tap.*user [^ ]*"
ip -4 addr show "$TAP" | grep inet

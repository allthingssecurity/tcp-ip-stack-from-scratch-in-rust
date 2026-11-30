#!/bin/sh
# Chapter 14's baseline: rnet on a TAP device, reached through the VM's
# real NIC. The kernel receives the frame on ens4, finds the alias IP
# routed to tap0 and forwards it there; rnet answers on tap0 and the
# kernel forwards the answer out of ens4 to the gateway. This is what a
# TAP-based stack costs once it has to talk to other machines: the
# kernel's receive and forwarding path runs for every frame anyway.
# Run it as yourself (tap-up.sh gives tap0 to you); it uses sudo.
# Usage: sh tap-fwd.sh up|down
cd "$(dirname "$0")"
. ./lab-env.sh
case ${1:?usage: tap-fwd.sh up|down} in
up)
  sh ../lab/tap-up.sh >/dev/null
  sudo sysctl -qw net.ipv4.ip_forward=1
  sudo ip route replace "$ALIAS/32" dev tap0
  echo "tap-fwd: $ALIAS routed to tap0, forwarding on"
  ip route get "$ALIAS" | head -1 ;;
down)
  sudo ip route del "$ALIAS/32" dev tap0 2>/dev/null || true
  sudo sysctl -qw net.ipv4.ip_forward=0
  echo "tap-fwd: route removed, forwarding off" ;;
esac

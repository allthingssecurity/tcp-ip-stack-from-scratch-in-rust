#!/bin/sh
# Loss and delay on tap0, on the kernel's side of the link.
#   sh lossy.sh delay MS            netem delay on what the kernel sends
#   sh lossy.sh drop PORT N[,N..]   drop rnet's data segments number N
#                                   (from 0, retransmissions counted) to
#                                   the kernel's PORT (nftables)
#   sh lossy.sh in ARGS..           netem ARGS on what the kernel receives
#                                   from rnet (an ifb device on tap0's
#                                   ingress, as tc-netem(8) advises)
#   sh lossy.sh out ARGS..          netem ARGS on what the kernel sends
#   sh lossy.sh show | clear
set -e
case "$1" in
delay)
  sudo tc qdisc replace dev tap0 root netem delay "$2"ms ;;
drop)
  sudo nft add table ip lossy
  sudo nft add chain ip lossy pre "{ type filter hook prerouting priority -300; }"
  sudo nft add rule ip lossy pre iif tap0 tcp dport "$2" ip length gt 100 \
    numgen inc mod 100000 "{ $3 }" counter drop ;;
in)
  shift
  sudo modprobe ifb numifbs=0
  sudo ip link add ifb0 type ifb 2>/dev/null || true
  sudo ip link set ifb0 up
  sudo tc qdisc replace dev tap0 handle ffff: ingress
  sudo tc filter replace dev tap0 parent ffff: matchall \
    action mirred egress redirect dev ifb0
  sudo tc qdisc replace dev ifb0 root netem "$@" ;;
out)
  shift
  sudo tc qdisc replace dev tap0 root netem "$@" ;;
show)
  tc -s qdisc show dev tap0 | grep -A1 netem || true
  tc -s qdisc show dev ifb0 2>/dev/null | grep -A1 netem || true
  sudo nft list table ip lossy 2>/dev/null | grep counter || true ;;
clear)
  sudo tc qdisc del dev tap0 root 2>/dev/null || true
  sudo tc qdisc del dev tap0 ingress 2>/dev/null || true
  sudo ip link del ifb0 2>/dev/null || true
  sudo nft delete table ip lossy 2>/dev/null || true ;;
esac

#!/bin/sh
# Let rnet reach past tap0. rnet sends everything off-link to 10.0.0.1,
# the kernel's side of tap0. Two changes make the kernel pass it on:
#  - net.ipv4.ip_forward=1: the kernel routes packets that are not for
#    one of its own addresses, instead of dropping them;
#  - a masquerade rule: packets from 10.0.0.0/24 that leave through the
#    VM's NIC get the VM's own address as their source. Google Cloud only
#    delivers replies to addresses it gave the VM (10.0.0.2 is not one),
#    and conntrack remembers each rewrite to undo it on the replies.
# Undo with nat-down.sh. Usage: sh nat-up.sh [NIC]  (default: the NIC of
# the default route, ens4 on the lab VMs)
set -e
NIC=${1:-$(ip -4 route show default | awk '{print $5; exit}')}
sudo sysctl -qw net.ipv4.ip_forward=1
# "table" then "delete table" makes the script safe to run twice.
sudo nft -f - <<NFT
table ip rnet
delete table ip rnet
table ip rnet {
  chain post {
    type nat hook postrouting priority srcnat; policy accept;
    ip saddr 10.0.0.0/24 oifname "$NIC" masquerade
  }
}
NFT
echo "net.ipv4.ip_forward = $(sysctl -n net.ipv4.ip_forward)"
sudo nft list table ip rnet

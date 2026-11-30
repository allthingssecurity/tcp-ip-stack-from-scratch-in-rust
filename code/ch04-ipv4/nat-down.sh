#!/bin/sh
# Undo nat-up.sh: no masquerading, no forwarding.
sudo nft delete table ip rnet 2>/dev/null || true
sudo sysctl -qw net.ipv4.ip_forward=0
echo "net.ipv4.ip_forward = $(sysctl -n net.ipv4.ip_forward)"

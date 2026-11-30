#!/bin/sh
# Inside the server VM, as root, before AF_XDP: gve loads an XDP program
# only with as many RX as TX queues and at most half the maximum
# (gve_verify_xdp_configuration), and `ethtool -L` does not survive a
# reboot, so this runs every time. virtio_net has two queues on an e2
# and spreads flows over both (RSS), but rnet has one socket, on queue
# 0: a flow hashed to queue 1 would find no socket and go to the kernel,
# which drops it. So one queue there too, until chapter 15. The NIC
# resets when the queue count changes: run it under nohup.
# Usage: sudo sh nic-setup.sh
cd "$(dirname "$0")"
. ./lab-env.sh
echo "== $IF: driver $DRIVER, MTU $MTU, MAC $MAC; gateway $GW at $GWMAC"
echo "== alias ${ALIAS:-none}; local route: $(ip route show table local |
  grep -c "$ALIAS") (0: the kernel does not own it)"
if [ "$DRIVER" = gve ]; then
  MAX=$(ethtool -l "$IF" | awk '/^RX:/{print $2; exit}')
  CUR=$(ethtool -l "$IF" | awk '/^RX:/{n++} n==2{print $2; exit}')
  if [ "$CUR" != 1 ]; then
    ethtool -L "$IF" rx 1 tx 1
    sleep 3
  fi
  echo "== gve queues: max $MAX, now rx 1 tx 1"
fi
if [ "$DRIVER" = virtio_net ]; then
  ethtool -L "$IF" combined 1
  sleep 2
  echo "== virtio_net queues: combined 1"
fi
ethtool -l "$IF" | sed -n '/Current/,$p'
ethtool -k "$IF" | grep -E "^(rx|tx)-checksumming|segmentation-offload|receive-offload|rx-gro-hw"
xdp-loader features "$IF" 2>/dev/null | grep -E "XSK_ZEROCOPY|NETDEV_XDP_ACT_BASIC|REDIRECT:" || true

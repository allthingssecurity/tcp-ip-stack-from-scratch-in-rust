#!/bin/sh
# Probe item 4: does the NIC driver accept a native XDP program? Builds
# xdp_pass.o (passes every frame, so SSH keeps working), halves the queue
# count if the driver needs that (gve: queues <= max/2), attaches in native
# (driver) mode for 20 s, shows what the kernel reports, then detaches.
# Run it with nohup: changing queues resets the NIC for a moment.
# Usage: sudo sh native-attach.sh [IFACE]
IF=${1:-ens4}
cd "$(dirname "$0")"
clang -O2 -g -target bpf -I/usr/include/x86_64-linux-gnu -c xdp_pass.c \
  -o xdp_pass.o || exit 1
echo "== $(ethtool -i $IF | head -1), mtu $(cat /sys/class/net/$IF/mtu)"
ethtool -l $IF
dmesg -C
echo "== native attach as configured"
ip link set dev $IF xdpdrv obj xdp_pass.o sec xdp && echo attached
ip link set dev $IF xdpdrv off 2>/dev/null
if [ "$(ethtool -i $IF | sed -n 's/^driver: //p')" = gve ]; then
  MAX=$(ethtool -l $IF | awk '/^RX:/{print $2; exit}')
  HALF=$((MAX / 2)); [ $HALF -ge 1 ] || HALF=1
  echo "== gve: ethtool -L $IF rx $HALF tx $HALF (max $MAX)"
  ethtool -L $IF rx $HALF tx $HALF; echo "exit $?"
  sleep 3; ethtool -l $IF | sed -n '/Current/,$p'
  echo "== native attach after the change"
  ip link set dev $IF xdpdrv obj xdp_pass.o sec xdp && echo attached
fi
ip -d link show $IF | grep -E -o "xdp.*|prog/xdp id [0-9]+.*" | head -3
sleep 20
ip link set dev $IF xdpdrv off; echo "detached: $(ip -d link show $IF | grep -c prog/xdp) programs left"
dmesg | sed 's/^\[[ 0-9.]*\] //'
echo DONE

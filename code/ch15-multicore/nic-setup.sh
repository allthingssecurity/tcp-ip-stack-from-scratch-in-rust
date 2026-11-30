#!/bin/sh
# Chapter 15, inside the server VM as root: N receive and N transmit
# queues on gve (XDP needs rx = tx <= half the maximum, so N <= max/2),
# then what RSS does with them: the indirection table and key (ethtool
# -x, where the driver shows them) and the CPU of each queue's
# interrupt. The NIC resets when the queue count changes: run it under
# nohup. Usage: sudo sh nic-setup.sh N
cd "$(dirname "$0")"
. ./lab-env.sh
N=${1:?usage: nic-setup.sh N}
echo "== $IF: driver $DRIVER, MTU $MTU, MAC $MAC; gateway $GW at $GWMAC"
# alias-ip.sh own drops the guest agent's local route on ens4; a C3's
# NIC is ens3, so drop it here for whatever the NIC is called.
if ip route show table local | grep -q "local $ALIAS "; then
  ip route del local "$ALIAS"/32 dev "$IF" table local
fi
echo "== alias ${ALIAS:-none}; local route: $(ip route show table local |
  grep -c "$ALIAS") (0: the kernel does not own it)"
CUR=$(ethtool -l "$IF" | awk '/^RX:/{n++} n==2{print $2; exit}')
if [ "$CUR" != "$N" ]; then
  ethtool -L "$IF" rx "$N" tx "$N"
  sleep 4
fi
ethtool -l "$IF" | sed -n '/Current/,/^TX/p' | tr -s '\t' ' ' | tr '\n' ' '
echo
# gve runs XDP only with 2 KiB receive buffers (gve_verify_xdp_configuration);
# a C3's queue format (DQO) starts with 4 KiB ones.
BUF=$(ethtool -g "$IF" 2>/dev/null | awk '/^RX Buf Len:/{print $4}')
if [ -n "$BUF" ] && [ "$BUF" != 2048 ]; then
  ethtool -G "$IF" rx-buf-len 2048
  sleep 4
fi
# And not with hardware GRO, which a C3 has on ("XDP is not supported
# when HW-GRO is on", from the driver).
if ethtool -k "$IF" | grep -q "^rx-gro-hw: on$"; then
  ethtool -K "$IF" rx-gro-hw off
  sleep 4
fi
echo "== receive buffers: $(ethtool -g "$IF" | awk '/^RX Buf Len:/{print $4}') bytes; $(ethtool -k "$IF" | grep "^rx-gro-hw")"
echo "== ethtool -x $IF"
ethtool -x "$IF" 2>&1 | grep -vE "^$"
echo "== receive queue -> CPU of its interrupt: $(sh queue-cpus.sh "$N")"

#!/bin/sh
# Chapter 15: what a VM's NIC offers for many cores, read from the VM.
# Queues (ethtool -l), the RSS hash, key and indirection table
# (ethtool -x), n-tuple steering rules (ethtool -n), which CPU each of
# gve's interrupts goes to, and which CPUs share a physical core.
# Usage: sudo sh nic-info.sh [IFACE]
IF=${1:-$(ip -4 route show default | awk '{print $5; exit}')}
echo "== $IF: $(ethtool -i "$IF" | sed -n 's/^driver: //p'), $(nproc) CPUs"
echo "== ethtool -l"; ethtool -l "$IF"
echo "== ethtool -x (RSS)"; ethtool -x "$IF" 2>&1
echo "== ethtool -n (n-tuple rules)"; ethtool -n "$IF" 2>&1
echo "== ethtool -k: ntuple and hashing"
ethtool -k "$IF" | grep -E "ntuple|receive-hashing"
echo "== ethtool -n rx-flow-hash tcp4"
ethtool -n "$IF" rx-flow-hash tcp4 2>&1
echo "== gve in the kernel log"
dmesg | grep -i gve | grep -viE "link is up|link is down" | tail -8
echo "== interrupts: name, IRQ, effective CPU"
for d in /sys/class/net/"$IF"/device/msi_irqs/*; do
  n=$(basename "$d")
  name=$(awk -v n="$n:" '$1 == n {print $NF}' /proc/interrupts)
  printf "%-4s %-36s cpu %s\n" "$n" "$name" \
    "$(cat /proc/irq/"$n"/effective_affinity_list 2>/dev/null)"
done
echo "== irqbalance: $(systemctl is-active irqbalance 2>/dev/null)"
echo "== CPUs and cores (lscpu -e)"
lscpu -e=CPU,CORE,SOCKET,NODE

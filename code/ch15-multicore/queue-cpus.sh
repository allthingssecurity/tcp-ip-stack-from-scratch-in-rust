#!/bin/sh
# Chapter 15: the CPU that services each of the first N receive queues of
# a gve NIC, as a list for rnet's --cpus. gve has one interrupt (notify
# block) per queue: blocks 0 .. B/2-1 for the transmit queues, B/2 ..
# B-1 for the receive queues (gve_rx_idx_to_ntfy at v7.0), named
# gve-ntfy-blkK; /proc/irq/IRQ/effective_affinity_list says where each
# one runs.
# Usage: sh queue-cpus.sh N [IFACE]   prints e.g. 0,1,2,3
N=${1:?usage: queue-cpus.sh N [IFACE]}
IF=${2:-$(ip -4 route show default | awk '{print $5; exit}')}
B=$(grep -c "gve-ntfy-blk" /proc/interrupts)
cpus=""
q=0
while [ "$q" -lt "$N" ]; do
  irq=$(awk -v b="gve-ntfy-blk$((B / 2 + q))@" 'index($NF, b) == 1 {
    sub(":", "", $1); print $1 }' /proc/interrupts)
  cpus="$cpus${cpus:+,}$(cat /proc/irq/"$irq"/effective_affinity_list)"
  q=$((q + 1))
done
echo "$cpus"

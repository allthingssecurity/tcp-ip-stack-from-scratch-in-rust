#!/bin/sh
# Chapter 15 probe, server side: frames per receive queue of the NIC
# (gve's rx_completed_desc[N]), printed now. Run it before and after the
# client's flows; the difference is how RSS spread them.
# Usage: sh rss-queues.sh [IFACE]
IF=${1:-$(ip -4 route show default | awk '{print $5; exit}')}
ethtool -l "$IF" | sed -n '/Current/,/^TX/p' | tr '\n' ' '; echo
ethtool -S "$IF" | grep -E "rx_completed_desc\[|rx_queue_[0-9]+_packets" |
  tr -d ' ' | tr '\n' ' '; echo

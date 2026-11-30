#!/bin/sh
# Large answers to many connections. The TAP device's transmit queue in
# rnet holds 256 frames per flush; 50 connections each answered with
# 16 KiB or 1 MiB have far more segments ready than that. TCP must stop
# when the queue is full and go on after the flush (Tx::room, chapter
# 11), not hand the queue frames it would drop: rhttpd's --stats shows
# how often a socket found the queue full (tcp_tx_queue_full), how many
# frames the queue refused (tx_no_room, which should stay absent) and
# what that cost (tcp_retransmits, tcp_timeouts). tap0's own counters
# show whether the kernel dropped anything on its side: "kernel tx
# dropped" are frames the kernel sent towards rnet that the TAP's queue
# (txqueuelen frames) had no room for; bpftrace names the drop reason.
# The last run repeats 1 MiB with a ten times longer queue on tap0.
# Usage: sh txroom.sh
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=${BIN:-../rnet/target/release}
TCP=${TCP:-nagle=off,delayed_ack=40ms}
sh ../lab/tap-up.sh >/dev/null
link() {
  ip -s link show tap0 | awk -v w="$1" '/RX:/ {getline; rx = $2 " frames, dropped " $4}
    /TX:/ {getline; tx = $2 " frames, dropped " $4}
    END {print "tap0 " w ": kernel rx " rx "; kernel tx " tx}'
}
for run in 16k:1000 1m:1000 1m:10000; do
  page=${run%:*} qlen=${run#*:}
  sudo ip link set dev tap0 txqueuelen $qlen
  # Reason 82 is FULL_RING in the tracepoint's format at v7.0
  # (/sys/kernel/tracing/events/skb/kfree_skb/format); 2 (NOT_SPECIFIED)
  # is everyday noise.
  sudo bpftrace -q -e 'tracepoint:skb:kfree_skb /args->reason == 82/ {
      @full_ring[ksym(args->location),
        ((struct sk_buff *)args->skbaddr)->dev->name] = count(); }
    tracepoint:skb:kfree_skb /args->reason != 82 && args->reason != 2/ {
      @other_reason[args->reason] = count(); }' \
    > $OUT/txroom-drops.txt 2>&1 &
  BT=$!
  sleep 3
  $BIN/rhttpd --seed 1 -w 14 --stats --tcp $TCP > $OUT/txroom-$page.txt 2>&1 &
  SRV=$!
  sleep 0.5
  echo "-- wrk -t1 -c50 -d10s http://10.0.0.2/$page, tap0 txqueuelen $qlen"
  link before
  wrk -t1 -c50 -d10s http://10.0.0.2/$page |
    grep -E "requests in|Requests/sec|Transfer/sec|Socket errors|Non-2xx"
  wait $SRV
  link after
  sudo pkill -INT -x bpftrace || true
  wait $BT || true
  echo "kernel drop reasons (kfree_skb):"
  grep -E "^@" $OUT/txroom-drops.txt || echo "  none"
  grep -E "^rhttpd: [0-9]|^ *(ip_tx|tx_no_room|tcp_(tx|retrans|fast|time|sack|dup))" \
    $OUT/txroom-$page.txt || true
done
sudo ip link set dev tap0 txqueuelen 1000

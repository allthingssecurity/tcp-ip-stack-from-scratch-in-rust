#!/bin/sh
# Chapter 3: rnet on the link. Four exchanges, all captured on tap0:
#  1. the kernel's ping makes it ask who has 10.0.0.2; rnet answers;
#  2. arping asks again, first by broadcast, then unicast;
#  3. rnet asks who has 10.0.0.1 (and who has 10.0.0.9, which nobody has);
#  4. the kernel's entry for us goes stale, and the kernel checks back.
# rping without a target only answers (ARP here, ping in chapter 4).
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sudo tcpdump -n -e -tt -i tap0 -w $OUT/ch03-arp.pcap 2>/dev/null &
sleep 1

echo "== 1, 2: rping answers; the kernel pings, then arping asks"
$BIN/rping -vvv --stats -w 6 --seed 1 > $OUT/answer.txt &
RNET=$!
sleep 1
echo "-- ip neigh show dev tap0 (before)"; ip neigh show dev tap0
echo "-- ping -c 1 10.0.0.2"; ping -c 1 10.0.0.2 | sed -n 2p
echo "-- ip neigh show dev tap0 (after)"; ip neigh show dev tap0
echo "-- sudo arping -c 2 -I tap0 10.0.0.2"
sudo arping -c 2 -I tap0 10.0.0.2
wait $RNET
echo "-- rping's trace and counters"; cat $OUT/answer.txt

echo "== 3: rnet asks for 10.0.0.1, then for 10.0.0.9"
$BIN/rping -vvv --stats --seed 2 -c 1 10.0.0.1
$BIN/rping -vvv --stats --seed 3 -c 1 -W 4 10.0.0.9 || true

echo "== 4: the kernel's entry for 10.0.0.2 over 70 s"
for k in base_reachable_time_ms delay_first_probe_time ucast_solicit \
         mcast_solicit retrans_time_ms; do
  echo "net.ipv4.neigh.tap0.$k = $(sysctl -n net.ipv4.neigh.tap0.$k)"
done
sudo ip neigh flush dev tap0
$BIN/rping -vvv -w 72 --seed 4 > $OUT/stale.txt &
RNET=$!
sleep 1
T0=$(date +%s)
for i in $(seq 0 34); do
  # A ping every 10 s keeps the kernel using the entry.
  if [ $((i % 5)) -eq 0 ]; then ping -c 1 -W 1 10.0.0.2 >/dev/null; fi
  printf '%3ds  %s\n' $(( $(date +%s) - T0 )) "$(ip neigh show dev tap0)"
  sleep 2
done
wait $RNET
echo "-- rping's trace (ARP only)"; grep ARP $OUT/stale.txt
sleep 1
sudo pkill -INT -x tcpdump || true
sleep 1
echo "== tcpdump -n -e -tt -r ch03-arp.pcap arp"
tcpdump -n -e -tt -r $OUT/ch03-arp.pcap arp 2>/dev/null

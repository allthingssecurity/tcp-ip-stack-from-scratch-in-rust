#!/bin/sh
# Chapter 16, warstories-ch16.md story 1: a proxy killed without closing
# leaves its upstream connections ESTABLISHED on the kernel's side. A new
# rginx with the same --seed picks the same ephemeral port for its first
# upstream connection; the kernel answers that SYN with a challenge ACK
# for the old connection, rnet answers the ACK with a RST (RFC 9293
# 3.10.7.3), and the SYN waits for its retransmission, 1 s later.
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
sh mkwww.sh www >/dev/null
sh ../lab/tap-up.sh >/dev/null
pkill -x kvring-k 2>/dev/null || true
$BIN/kvring-k 10.0.0.1:6379 > $OUT/stale-kvring-k.txt 2>&1 &
KK=$!
sleep 0.3
redis-cli -h 10.0.0.1 SET greeting hello
T="curl -s -o /dev/null -w %{http_code},%{time_total}s\n"
echo "-- rginx --seed 1, one /kv/ request, then kill -9"
$BIN/rginx -c rginx.conf --seed 1 -w 30 > $OUT/stale-1.txt 2>&1 &
RG=$!; sleep 0.5
$T http://10.0.0.2/kv/greeting
kill -9 $RG; wait $RG 2>/dev/null || true
echo "-- ss -tn state established sport = :6379 (the kernel's side)"
ss -tnH state established "( sport = :6379 )"
sudo tcpdump --immediate-mode -U -n -tt -S -s 128 -i tap0 \
  -w $OUT/stale.pcap tcp port 6379 2>/dev/null &
sleep 1
echo "-- rginx --seed 1 again, the same request"
$BIN/rginx -c rginx.conf --seed 1 -w 30 > $OUT/stale-2.txt 2>&1 &
RG=$!; sleep 0.5
$T http://10.0.0.2/kv/greeting
$T http://10.0.0.2/kv/greeting
kill -9 $RG; wait $RG 2>/dev/null || true
sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5
tcpdump -n -tt -S -r $OUT/stale.pcap 2>/dev/null | head -12
echo "-- rginx with a random seed: a new port"
$BIN/rginx -c rginx.conf -w 30 > $OUT/stale-3.txt 2>&1 &
RG=$!; sleep 0.5
$T http://10.0.0.2/kv/greeting
kill -9 $RG; wait $RG 2>/dev/null || true
kill $KK

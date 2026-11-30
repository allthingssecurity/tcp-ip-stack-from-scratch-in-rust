#!/bin/sh
# Chapter 12: SACK and timestamps. rnet on tap0, the kernel on 10.0.0.1,
# netem and nftables on the kernel's side (code/ch08-retransmit/lossy.sh).
#  1. the handshake: what rnet and the kernel offer and agree on;
#  2. four segments of one window lost (numbers 40, 42, 44 and 46), 10 ms
#     of delay, 300 kB from rnet to the kernel, SACK on and off, 3 runs;
#  3. (removed: dropping the kernel's segments in its own output hook is a
#     local drop, which the kernel repairs before anything reaches the wire)
#  4. random loss, 2 MB, 10 ms of delay, 1% (3 runs) and 5% (5 runs): rnet
#     sending to the kernel, SACK on and off;
#  5. the same, the kernel sending to rnet, rnet's SACK on and off;
#  6. the same, the kernel on both ends (code/ch08-retransmit/kloss.sh);
#  7. timestamps: an RTT sample through a segment sent four times, and
#     PAWS against an old segment replayed into the window (paws.py), on
#     rnet and between two kernels.
# rnet runs with Linux's 200 ms RTO floor (rto_min=200ms), so that what
# differs is the loss recovery. Usage: ./run.sh [1 2 4 5 6 7]... (all by default)
set -e
cd "$(dirname "$0")"
HERE=$(pwd)
OUT=$HERE/out; mkdir -p $OUT
BIN=../rnet/target/release
L="sh ../ch08-retransmit/lossy.sh"
K="python3 $HERE/../ch11-congestion/ktool.py"
REF="python3 $HERE/../ref-kernel/reftool.py"
R="--tcp rto_min=200ms"
PARTS=${*:-1 2 4 5 6 7}
sh ../lab/tap-up.sh >/dev/null
sudo sysctl -qw net.ipv4.tcp_no_metrics_save=1
sudo ip neigh flush dev tap0
sudo ethtool -K tap0 gso off gro off
# TCP builds GSO packets whatever the device says, and netem (and an
# nftables rule in the output hook) would see 64 KB at a time: one
# segment per packet from here on (research/notes-ch11.md).
sudo ip link set dev tap0 gso_max_segs 1
$L clear

cap() { sudo tcpdump --immediate-mode -U -B 32768 -n -s 160 -i tap0 -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
text() { tcpdump -n -tt -S -r $OUT/$1.pcap 2>/dev/null > $OUT/$1.pcap.txt; }
nstat_reset() { NSTAT_HISTORY=$OUT/nstat nstat -n; }
nstat_show() { NSTAT_HISTORY=$OUT/nstat nstat 2>/dev/null |
  grep -E "RetransSegs|Timeouts|Recovery|FastRetrans|SACK|Sack|LostRetrans|DSACK|PAWS" || true; }
rtx() {
  tshark -r "$OUT/$1.pcap" -o tcp.relative_sequence_numbers:FALSE \
    -Y "tcp.analysis.retransmission or tcp.analysis.fast_retransmission" \
    -T fields -e frame.time_epoch -e ip.src -e tcp.seq -e tcp.len 2>/dev/null
}
# rsend NAME BYTES [rnet options]: rnc sends BYTES to the kernel's sink.
rsend() {
  name=$1 bytes=$2; shift 2
  $K sink 5001 > $OUT/$name-sink.txt 2>&1 &
  SINK=$!
  sleep 0.3
  $BIN/rnc -q --info --stats -s $bytes -w 120 "$@" 10.0.0.1 5001 \
    > $OUT/$name.txt 2>&1 || echo "rnc exit status $?"
  wait $SINK || true
  grep "^sink:" $OUT/$name-sink.txt | grep -v listening
  grep -o -E "retrans:[0-9]* timeouts:[0-9]* fast_retrans:[0-9]*|lost_retrans:[0-9]*" $OUT/$name.txt | tr "\n" " "
  grep -E "tcp_rescue" $OUT/$name.txt | tr -s " " || echo
}
# krecv NAME BYTES [rnet options]: the kernel sends BYTES to rnc -l.
krecv() {
  name=$1 bytes=$2; shift 2
  nstat_reset
  $BIN/rnc -q --info -l 5002 -w 120 "$@" > $OUT/$name.txt 2>&1 &
  RNC=$!
  sleep 0.3
  $REF connect 10.0.0.2 5002 send $bytes > $OUT/$name-client.txt 2>&1 || true
  wait $RNC || true
  grep -o "received [0-9]* bytes in [0-9.]* s" $OUT/$name.txt
  nstat_show | tr -s " " | tr "\n" ";"; echo
}

for part in $PARTS; do case $part in
1)
  echo "== 1: the handshake"
  cap ch12-hello
  $K sink 5001 > /dev/null 2>&1 &
  sleep 0.3
  $BIN/rnc -q --info -e "hello\n" 10.0.0.1 5001 2>&1 | grep -v connected
  sleep 0.5
  cap_stop
  text ch12-hello
  head -4 $OUT/ch12-hello.pcap.txt
  ;;
2)
  echo "== 2: four losses in one window, rnet sends 300 kB, 10 ms"
  $L clear
  $L in delay 10ms limit 10000
  for sack in on off; do
    for run in 1 2 3; do
      echo "-- sack=$sack, run $run"
      $L drop 5001 40,42,44,46
      [ $run = 1 ] && cap ch12-four-rnet-$sack
      rsend four-rnet-$sack-$run 300000 --tcp sack=$sack $R
      [ $run = 1 ] && { cap_stop; text ch12-four-rnet-$sack; rtx ch12-four-rnet-$sack; }
      sudo nft delete table ip lossy
    done
  done
  $L clear
  ;;
4)
  echo "== 4: random loss on what rnet sends: 2 MB, 10 ms"
  for loss in 1 5; do
    runs="1 2 3"; [ $loss = 5 ] && runs="1 2 3 4 5"
    for sack in on off; do
      for run in $runs; do
        echo "-- loss $loss%, sack=$sack, run $run"
        $L clear
        $L in delay 10ms loss ${loss}% limit 10000
        rsend loss-rnet-$loss-$sack-$run 2000000 --tcp sack=$sack $R
      done
    done
  done
  $L clear
  ;;
5)
  echo "== 5: random loss on what the kernel sends to rnet: 2 MB, 10 ms"
  for loss in 1 5; do
    runs="1 2 3"; [ $loss = 5 ] && runs="1 2 3 4 5"
    for sack in on off; do
      for run in $runs; do
        echo "-- loss $loss%, rnet sack=$sack, run $run"
        $L clear
        $L out delay 10ms loss ${loss}% limit 10000
        krecv loss-kernel-$loss-$sack-$run 2000000 --tcp sack=$sack
      done
    done
  done
  $L clear
  ;;
6)
  echo "== 6: the kernel on both ends, the same loss and delay"
  for loss in 1 5; do
    runs="1 2 3"; [ $loss = 5 ] && runs="1 2 3 4 5"
    for sack in 1 0; do
      for run in $runs; do sudo OUT=/tmp/ref-ch12 sh ../ch08-retransmit/kloss.sh $loss $sack; done
    done
  done
  ;;
7)
  echo "== 7a: the last of 5 segments lost three times, timestamps on and off"
  $L clear
  $L in delay 10ms limit 10000
  for ts in off on; do
    echo "-- timestamps=$ts"
    $L drop 5001 4,5,6
    rsend tail3-$ts $((5 * 1448)) --tcp timestamps=$ts
    sudo nft delete table ip lossy
    grep -o "rto:[0-9]* backoff:[0-9]* rtt:[0-9./]*" $OUT/tail3-$ts.txt
  done
  $L clear
  echo "== 7b: PAWS, an old segment replayed into the window"
  for ts in on off; do
    echo "-- rnet, timestamps=$ts"
    $BIN/rnc -l 5003 -w 15 --stats --tcp timestamps=$ts \
      > $OUT/paws-rnet-$ts.out 2> $OUT/paws-rnet-$ts.txt &
    RNC=$!
    sleep 0.3
    cap ch12-paws-rnet-$ts
    sudo python3 paws.py tap0 10.0.0.2 5003
    wait $RNC || true
    cap_stop
    text ch12-paws-rnet-$ts
    # What rnc received (300 bytes), then its counters.
    printf "rnc received: "; head -c 300 $OUT/paws-rnet-$ts.out | $K runs
    grep -E "tcp_paws|tcp_out_of" $OUT/paws-rnet-$ts.out || true
  done
  for ts in 1 0; do
    echo "-- the kernel on both ends, net.ipv4.tcp_timestamps=$ts"
    sudo sh paws-kernel.sh $ts
  done
  ;;
esac; done

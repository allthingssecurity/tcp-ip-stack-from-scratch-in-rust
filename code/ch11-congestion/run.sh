#!/bin/sh
# Chapter 11: congestion control. rnet on tap0, the kernel on 10.0.0.1;
# netem (code/ch08-retransmit/lossy.sh) on the kernel's side of tap0, on
# the data direction only, as in the kernel's reference runs (ref f).
#  1. the congestion window over time through a 20 Mbit/s bottleneck with
#     100 ms of delay (netem holds at most 300 packets, delayed or queued):
#     rnet's Reno and CUBIC sending to the kernel for 60 s (rnc --cwnd),
#     then the kernel's CUBIC between two namespaces through the same
#     netem (kcubic.sh; its window from the tcp:tcp_probe tracepoint);
#  2. two segments of one window lost (nftables), no SACK: Reno, NewReno,
#     5 runs each;
#  3. throughput with 20 ms of delay, 1% loss and none, 15 s, 3 runs each:
#     rnet (reno, newreno, cubic) sending to the kernel; the kernel (reno,
#     cubic, bbr) sending to rnet;
#  4. the kernel on both ends, the same netem (code/ref-kernel/f-cc.sh).
# rnet runs with Linux's 200 ms RTO floor in 1 and 3 (rto_min=200ms), so
# the comparison is of congestion control, not of the timer's floor.
# Usage: ./run.sh [1|2|3|4]... (all by default). Run it as yourself; it
# uses sudo for tc, nft, tcpdump and bpftrace.
set -e
cd "$(dirname "$0")"
HERE=$(pwd)
OUT=$HERE/out; mkdir -p $OUT
BIN=../rnet/target/release
L="sh ../ch08-retransmit/lossy.sh"
K="python3 $HERE/ktool.py"
PARTS=${*:-1 2 3 4}
sh ../lab/tap-up.sh >/dev/null
sudo modprobe tcp_bbr
# No cached ssthresh or RTT from one run to the next (ref-kernel does the
# same in its namespaces).
sudo sysctl -qw net.ipv4.tcp_no_metrics_save=1
sudo ip neigh flush dev tap0
# One segment per packet on tap0, as on a wire: with GSO the kernel hands
# netem 64 KB bursts, and netem's loss would drop whole bursts.
sudo ethtool -K tap0 gso off gro off
# TCP builds GSO packets whatever the device says, and netem (and an
# nftables rule in the output hook) would see 64 KB at a time: one
# segment per packet from here on (research/notes-ch11.md).
sudo ip link set dev tap0 gso_max_segs 1
$L clear
echo "== settings"
sysctl net.ipv4.tcp_congestion_control net.ipv4.tcp_sack \
  net.ipv4.tcp_timestamps net.ipv4.tcp_window_scaling net.ipv4.tcp_rmem
ethtool -k tap0 | grep -E "^(tcp-segmentation|generic-segmentation|generic-receive)-offload"

cap() { sudo tcpdump --immediate-mode -U -B 32768 -n -s 128 -i tap0 -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }

# rsend NAME SECS [rnet options]: rnc sends to the kernel's sink for SECS s.
rsend() {
  name=$1 secs=$2; shift 2
  $K sink 5001 > $OUT/$name-sink.txt 2>&1 &
  SINK=$!
  sleep 0.3
  $BIN/rnc -q --info -t $secs -w $((secs + 30)) "$@" 10.0.0.1 5001 \
    > $OUT/$name.txt 2> $OUT/$name-rnc.txt || echo "rnc exit status $?"
  wait $SINK || true
  grep "^sink:" $OUT/$name-sink.txt | grep -v listening
  grep -o "retrans:[0-9]* timeouts:[0-9]* fast_retrans:[0-9]*.*" $OUT/$name-rnc.txt || true
}

# ksend NAME SECS CC [rnet options]: the kernel sends to rnc -l.
ksend() {
  name=$1 secs=$2 cc=$3; shift 3
  $BIN/rnc -q --info -l 5002 -w $((secs + 30)) "$@" > $OUT/$name.txt 2> $OUT/$name-rnc.txt &
  RNC=$!
  sleep 0.3
  $K send 10.0.0.2 5002 $secs $cc > $OUT/$name-send.txt 2>&1 || true
  wait $RNC || true
  grep "^send:" $OUT/$name-send.txt
  grep -o -E "(cubic|reno|bbr|retrans:[0-9/]*|lost:[0-9]*|cwnd:[0-9]*)" $OUT/$name-send.txt | tr "\n" " "; echo
  b=$(grep -o "received [0-9]* bytes in [0-9.]* s" $OUT/$name-rnc.txt)
  echo "rnc: $b" | awk '{ printf "%s = %.1f Mbit/s\n", $0, $3 * 8 / $6 / 1e6 }'
}

for part in $PARTS; do case $part in
1)
  echo "== 1: cwnd over time: 20 Mbit/s, 100 ms, netem limit 300, 60 s"
  for cc in reno cubic; do
    echo "-- rnet, cc=$cc"
    $L clear
    $L in delay 100ms rate 20mbit limit 300
    rsend ch11-cwnd-rnet-$cc 60 --cwnd \
      --tcp cc=$cc,send_buf=8388608,rto_min=200ms
    cp $OUT/ch11-cwnd-rnet-$cc.txt $OUT/cwnd-rnet-$cc.log
    grep -c cwnd $OUT/cwnd-rnet-$cc.log
    $L show | grep -E "netem|dropped"
  done
  echo "-- the kernel, cc=cubic, between two namespaces, the same netem"
  sudo OUT=$OUT sh kcubic.sh 60 delay 100ms rate 20mbit limit 300
  ;;
2)
  echo "== 2: two segments of one window lost, no SACK, 10 ms delay"
  $L clear
  $L in delay 10ms limit 10000
  for cc in reno newreno; do
    for run in 1 2 3 4 5; do
      echo "-- rnet, cc=$cc, sack=off, run $run"
      n=$cc-$run
      $L drop 5001 30,34
      cap ch11-two-$n
      $K sink 5001 > $OUT/two-$n-sink.txt 2>&1 &
      SINK=$!
      sleep 0.3
      $BIN/rnc -q --info --stats -s 200000 -w 20 --tcp cc=$cc,sack=off \
        10.0.0.1 5001 > $OUT/two-$n.txt 2>&1 || echo "rnc exit status $?"
      wait $SINK || true
      cap_stop
      sudo nft delete table ip lossy
      grep "^sink:" $OUT/two-$n-sink.txt | grep -v listening
      grep -o "retrans:[0-9]* timeouts:[0-9]* fast_retrans:[0-9]*" $OUT/two-$n.txt
      tcpdump -n -tt -S -r $OUT/ch11-two-$n.pcap 2>/dev/null > $OUT/ch11-two-$n.pcap.txt
      tshark -r "$OUT/ch11-two-$n.pcap" -o tcp.relative_sequence_numbers:FALSE \
        -Y "tcp.analysis.retransmission or tcp.analysis.fast_retransmission" \
        -T fields -e frame.time_epoch -e tcp.seq -e tcp.len 2>/dev/null
    done
  done
  $L clear
  ;;
3)
  echo "== 3: throughput, 20 ms one way, 15 s, 3 runs (Mbit/s at the receiver)"
  for loss in 1 0; do
    for cc in reno newreno cubic; do
      for run in 1 2 3; do
        echo "-- loss $loss%, rnet $cc, run $run"
        $L clear
        if [ $loss = 0 ]; then $L in delay 20ms limit 10000
        else $L in delay 20ms loss $loss% limit 10000; fi
        rsend ch11-tp-rnet-$cc-loss$loss-$run 15 \
          --tcp cc=$cc,send_buf=8388608,rto_min=200ms
      done
    done
    for cc in reno cubic bbr; do
      for run in 1 2 3; do
        echo "-- loss $loss%, kernel $cc, run $run"
        $L clear
        if [ $loss = 0 ]; then $L out delay 20ms limit 10000
        else $L out delay 20ms loss $loss% limit 10000; fi
        ksend ch11-tp-kernel-$cc-loss$loss-$run 15 $cc --tcp recv_buf=8388608
      done
    done
  done
  $L clear
  ;;
4)
  echo "== 4: the kernel on both ends (ref-kernel/f-cc.sh)"
  sudo OUT=/tmp/ref-ch11 sh ../ref-kernel/f-cc.sh 2>&1 | grep -E "RESULT|summary|^ +[0-9]+%|loss cc"
  ;;
esac; done

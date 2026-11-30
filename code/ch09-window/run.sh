#!/bin/sh
# Chapter 9: flow control between rnet and the kernel's stack on tap0.
#  1. window scaling: rnet sends 1 MB to a kernel server that does not
#     read for 15 s (reference d with rnet as the sender): the options in
#     the SYNs, the kernel's ss at 2, 6 and 12 s, rnet's zero-window
#     probes, the window update when the reader wakes;
#  2. the other way: the kernel sends 1 MB to rnet, which does not read
#     for 15 s: the kernel's probes and rnet's answers;
#  3. the same as 1 with rnet's window_scale=off;
#  4. write-write-read, 20 requests (reference c), 3 runs each: rnet
#     sends with Nagle to the kernel (stall), with TCP_NODELAY; the
#     kernel sends with Nagle to rnet with Linux's delayed ACK (stall),
#     with rnet's default (an ACK at once for PSH), and with the kernel's
#     TCP_NODELAY;
#  5. a slow reader on rnet (100 bytes every 10 ms), SWS avoidance on
#     and off: rnet's windows and the kernel's segment sizes.
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT; rm -f $OUT/*
BIN=../rnet/target/release
REF="python3 ../ref-kernel/reftool.py"
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sudo ss -K dst 10.0.0.2 > /dev/null 2>&1 || true
sh ../ch08-retransmit/lossy.sh clear
cap() { sudo tcpdump --immediate-mode -U -B 32768 -n -tt -S -s 128 -i tap0 -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
show() { tcpdump -n -tt -S -r "$OUT/$1.pcap" 2>/dev/null; }
kss() { ss -tinom "( sport = :$1 or dport = :$1 )" | sed 1d; }
# segs NAME SRC: data segment sizes sent by SRC (10.0.0.1 or 10.0.0.2).
# zw NAME: the zero-window phase of a capture: from the first segment
# that offers a zero window to four segments after the last one.
zw() { show "$1" | awk '/, win 0,/ {if (!f) f = NR; l = NR} {line[NR] = $0}
  END {for (i = f; i <= l + 4 && i <= NR; i++) print line[i]}'; }
segs() { show "$1" | grep "IP $2\." | grep -o "length [1-9][0-9]*" |
  awk '{print $2}' | sort -n | uniq -c | sort -k2 -n | awk '{printf "  %s: %s\n", $2, $1}'; }

echo "== settings"
sysctl net.ipv4.tcp_rmem net.ipv4.tcp_wmem net.ipv4.tcp_congestion_control
ethtool -k tap0 | grep -E "^(tcp-segmentation|generic-segmentation|generic-receive)"

echo "== 1: rnet sends 1 MB, the kernel's reader sleeps 15 s"
$REF serve 5006 stall 15 > $OUT/s1-srv.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch09-zw-rnet
$BIN/rflow --info --stats connect 10.0.0.1 5006 send 1000000 > $OUT/s1-rnet.txt 2>&1 &
RNET=$!
last=0
for t in 2 6 12; do
  sleep $((t - last)); last=$t
  echo "-- $t s: ss -tinom on the kernel's side"
  kss 5006
done
wait $RNET || true
wait $SRV || true
cap_stop
cat $OUT/s1-srv.txt
grep -E "^\[|^rnet:|tcp_window|tcp_retrans|tcp_time" $OUT/s1-rnet.txt
echo "-- the SYNs (tcpdump -v)"
tcpdump -n -tt -S -v -r $OUT/ch09-zw-rnet.pcap 2>/dev/null | grep -A1 "Flags \[S" | head -4
echo "-- the handshake and the first data"
show ch09-zw-rnet | sed -n '1,6p'
echo "-- the zero-window phase"
zw ch09-zw-rnet

echo "== 2: the kernel sends 1 MB, rnet's reader sleeps 15 s"
$BIN/rflow --info --stats serve 5007 stall 15 > $OUT/s2-rnet.txt 2>&1 &
RNET=$!
sleep 0.3
cap ch09-zw-kernel
$REF connect 10.0.0.2 5007 send 1000000 > $OUT/s2-cli.txt 2>&1 &
CLI=$!
last=0
for t in 2 6 12; do
  sleep $((t - last)); last=$t
  echo "-- $t s: ss -tinom on the kernel's side"
  kss 5007
done
wait $CLI || true
wait $RNET || true
cap_stop
cat $OUT/s2-cli.txt
grep -E "^\[|^rnet:|tcp_oow|tcp_out_of" $OUT/s2-rnet.txt
echo "-- the handshake"
show ch09-zw-kernel | sed -n '1,3p'
echo "-- the zero-window phase"
zw ch09-zw-kernel

echo "== 3: as 1, rnet with --tcp window_scale=off"
$REF serve 5008 stall 3 > $OUT/s3-srv.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch09-noscale
$BIN/rflow --info --tcp window_scale=off connect 10.0.0.1 5008 send 1000000 > $OUT/s3-rnet.txt 2>&1 &
RNET=$!
sleep 2
echo "-- 2 s: ss -tinom on the kernel's side"
kss 5008
wait $RNET || true
wait $SRV || true
cap_stop
grep -E "^\[|^rnet:" $OUT/s3-rnet.txt
show ch09-noscale | sed -n '1,4p'
echo "-- the largest window the kernel offered"
show ch09-noscale | grep "IP 10.0.0.1" | grep -o "win [0-9]*" | sort -k2 -n | tail -1

echo "== 4: write-write-read, 20 requests of 2 x 50 bytes, 3 runs each"
# wwr NAME RUN: one run; NAME picks who is client and the switches.
wwr() {
  name=$1 run=$2
  case $name in
  rnet-nagle|rnet-nodelay)
    $REF serve 5005 reply 100 > $OUT/w-srv.txt 2>&1 &
    SRV=$!; sleep 0.3
    [ $run = 1 ] && cap ch09-$name
    f=; [ $name = rnet-nodelay ] && f=--nodelay
    $BIN/rflow $f connect 10.0.0.1 5005 wwr 20 > $OUT/w-$name-$run.txt 2>&1 || true
    wait $SRV || true ;;
  *)
    case $name in
    kernel-delack) t="--tcp ack_push=off"; f= ;;
    kernel-pushack) t=; f= ;;
    kernel-nodelay) t="--tcp ack_push=off"; f=--nodelay ;;
    esac
    $BIN/rflow $t serve 5005 reply 100 > $OUT/w-srv.txt 2>&1 &
    SRV=$!; sleep 0.3
    [ $run = 1 ] && cap ch09-$name
    $REF connect 10.0.0.2 5005 wwr 20 $f > $OUT/w-$name-$run.txt 2>&1 || true
    wait $SRV || true ;;
  esac
  [ $run = 1 ] && cap_stop
  echo "-- $name, run $run: $(grep -E "min .* median" $OUT/w-$name-$run.txt | sed 's/.*client: //')"
}
for name in rnet-nagle rnet-nodelay kernel-delack kernel-pushack kernel-nodelay; do
  for run in 1 2 3; do wwr $name $run; done
done
for name in rnet-nagle kernel-delack kernel-pushack; do
  echo "-- $name, run 1: requests 1 to 3"
  grep -E "request +[123]:" $OUT/w-$name-1.txt
  echo "-- tcpdump: requests 1 to 3"
  show ch09-$name | sed -n '4,18p'
done

echo "== 5: a slow reader on rnet: 100 bytes every 10 ms"
for sws in on off; do
  echo "-- rnet --tcp sws=$sws"
  $BIN/rflow --stats --tcp sws=$sws,recv_buf=16384,window_scale=off serve 5009 slowread 100 > $OUT/s5-$sws.txt 2>&1 &
  RNET=$!
  sleep 0.3
  cap ch09-sws-$sws
  $REF connect 10.0.0.2 5009 send 100000 > $OUT/s5-cli-$sws.txt 2>&1 || true
  wait $RNET || true
  cap_stop
  grep -E "server: EOF" $OUT/s5-$sws.txt
  echo "   the kernel's data segments by size (bytes: count)"
  segs ch09-sws-$sws 10.0.0.1 | sort -t: -k2 -n -r | head -8
  echo "   rnet's windows (first 40 segments after the handshake)"
  show ch09-sws-$sws | grep "IP 10.0.0.2" | sed -n '2,41p' | grep -o "win [0-9]*" | tr '\n' ' '; echo
done

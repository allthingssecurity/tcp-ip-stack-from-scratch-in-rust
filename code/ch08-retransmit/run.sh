#!/bin/sh
# Chapter 8: reliable delivery. The kernel's side adds 10 ms of delay
# (lossy.sh), so a round trip is about 10 ms.
#  1. one segment lost in the middle: three duplicate ACKs, fast
#     retransmit;
#  2. the last segment lost: nothing to trigger duplicate ACKs, so the
#     timer: RFC 6298's 1 s floor, then Linux's 200 ms;
#  3. the last segment lost three times: the timer backs off;
#  4. random loss (netem, 1% and 5%) on 2 MB from rnet, 3 and 5 runs;
#     then the kernel on both ends (kloss.sh), with and without SACK;
#  5. the same loss on 2 MB from the kernel to rnet: how Linux recovers
#     when its peer offers no SACK;
#  6. 3 seconds in which every ACK is lost, both directions: rnet's
#     timeouts (with Linux's 200 ms floor), then the kernel's.
# Usage: ./run.sh [1|2|3|4|5|6]... (all by default)
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT; rm -f $OUT/*
PARTS=${*:-1 2 3 4 5 6}
part() { case " $PARTS " in *" $1 "*) return 0 ;; esac; return 1; }
BIN=../rnet/target/release
# The TCP of this chapter: no congestion window, SACK or timestamps
# (chapters 11 and 12 turn them on by default), and none of chapter 9's
# flow control (window scaling and a 256 KiB buffer, delayed ACKs,
# Nagle, SWS avoidance) or chapter 10's closing rules.
export RNET_TCP=cc=none,sack=off,timestamps=off,window_scale=off,recv_buf=65535,delayed_ack=off,nagle=off,sws=off,close_rst=off,tw_reuse=off
REF="python3 ../ref-kernel/reftool.py"
L="sh lossy.sh"
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
# One segment per packet on tap0, as on a wire. Linux's TCP builds GSO
# packets of up to 64 KB even on a device without GSO, and netem on tap0
# (section 5) would drop a whole burst at a time (chapter 11 found it).
sudo ip link set dev tap0 gso_max_segs 1
sudo ss -K dst 10.0.0.2 > /dev/null 2>&1 || true
$L clear
cap() { sudo tcpdump --immediate-mode -U -B 32768 -n -tt -S -s 128 -i tap0 -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
show() { tcpdump -n -tt -S -r "$OUT/$1.pcap" 2>/dev/null; }
nstat_reset() { NSTAT_HISTORY=$OUT/nstat nstat -n; }
nstat_show() { NSTAT_HISTORY=$OUT/nstat nstat 2>/dev/null |
  grep -E "Retrans|Timeout|Recovery|LossProbe|FastRetrans|DupAck|Reno|SACK|Lost|Spurious" || true; }
# send NAME BYTES [rnet options]: rnc sends BYTES to the kernel's sink.
send() {
  name=$1 bytes=$2; shift 2
  $REF serve 5001 sink > $OUT/$name-srv.txt 2>&1 &
  SRV=$!
  sleep 0.3
  cap $name
  $BIN/rnc "$@" --info --stats -s $bytes -w 60 10.0.0.1 5001 > $OUT/$name.txt 2>&1 ||
    echo "rnc exit status $?"
  wait $SRV || true
  cap_stop
  grep -E "^rnc|tcp_(re|fast|time|dup)" $OUT/$name.txt
  grep "server:" $OUT/$name-srv.txt | grep -v listening
}
rtx() {
  tshark -r "$OUT/$1.pcap" -o tcp.relative_sequence_numbers:FALSE \
    -Y "tcp.analysis.retransmission or tcp.analysis.fast_retransmission" \
    -T fields -e frame.time_epoch -e ip.src -e tcp.seq -e tcp.len \
    -e tcp.analysis.fast_retransmission -e tcp.analysis.rto 2>/dev/null
}

$L delay 10
if part 1; then
echo "== 1: rnet sends 30 segments, the 11th is lost once"
$L drop 5001 10
send ch08-fast $((30 * 1460))
$L show; sudo nft delete table ip lossy
show ch08-fast | sed -n '1,3p;4,${/length 1460/p;/10.0.0.1.5001 >.*length 0$/p}' | head -64
echo "-- tshark: retransmissions"
rtx ch08-fast
fi

if part 2; then
echo "== 2: rnet sends 10 segments, the last is lost once"
for t in "" "--tcp rto_min=200ms"; do
  echo "-- rnc ${t:-(RFC 6298 defaults)}"
  $L drop 5001 9
  send ch08-tail${t:+-200} $((10 * 1460)) $t
  sudo nft delete table ip lossy
  show ch08-tail${t:+-200} | grep -E "length 1460|ack [0-9]+, win [0-9]+, length 0$" | tail -6
done
fi

if part 3; then
echo "== 3: rnet sends 5 segments, the last is lost three times"
$L drop 5001 4,5,6
send ch08-backoff $((5 * 1460))
sudo nft delete table ip lossy
show ch08-backoff | grep -E "length 1460" | tail -5
fi

$L clear
if part 4; then
echo "== 4: random loss on what rnet sends: 2 MB, delay 10 ms"
for loss in 1 5; do
  runs="1 2 3"; [ $loss = 5 ] && runs="1 2 3 4 5"
  for run in $runs; do
    echo "-- loss $loss%, run $run"
    $L clear
    $L delay 10
    $L in loss ${loss}% limit 10000
    send ch08-loss$loss-$run 2000000 -q
    $L show | grep -E "netem|Sent" | grep -v "^qdisc netem.*root refcnt 2 limit 1000 delay"
  done
done
$L clear
echo "-- the kernel on both ends (two namespaces), the same loss and delay"
for loss in 1 5; do
  runs="1 2 3"; [ $loss = 5 ] && runs="1 2 3 4 5"
  for sack in 1 0; do
    for run in $runs; do sudo sh kloss.sh $loss $sack; done
  done
done
fi

if part 5; then
echo "== 5: the kernel sends 2 MB to rnet through the same loss"
for loss in 1 5; do
  echo "-- loss $loss%"
  $L out delay 10ms loss ${loss}% limit 10000
  nstat_reset
  cap ch08-klos$loss
  $BIN/rnc -q --info -l 5002 -w 60 > $OUT/klos$loss.txt 2>&1 &
  RNET=$!
  sleep 0.3
  $REF connect 10.0.0.2 5002 send 2000000 > $OUT/klos$loss-client.txt 2>&1 &
  CLI=$!
  for i in 1 2 3 4 5; do
    sleep 0.1
    ss -tino dst 10.0.0.2 | grep -o -E "(rto|rtt|cwnd|ssthresh|retrans|lost|reordering):[^ ]*" | tr '\n' ' '; echo
  done
  wait $CLI || true
  cat $OUT/klos$loss-client.txt
  wait $RNET || true
  cap_stop
  grep "^rnc" $OUT/klos$loss.txt
  nstat_show
  echo "tshark: $(rtx ch08-klos$loss | wc -l) retransmissions, $(rtx ch08-klos$loss | awk '$5==1' | wc -l) marked fast"
  $L show | grep -A1 "loss"
  $L clear
done
fi

if part 6; then
echo "== 6: every ACK lost for 3 seconds"
$L delay 10
echo "-- rnet sends; the kernel's ACKs are dropped from 0.5 s to 3.5 s"
$REF serve 5001 sink > $OUT/bo-srv.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch08-blackout-rnet
$BIN/rnc --info --stats -s 20000000 -w 60 --tcp rto_min=200ms 10.0.0.1 5001 > $OUT/bo-rnet.txt 2>&1 &
RNET=$!
sleep 0.5
sudo iptables -I OUTPUT -o tap0 -p tcp --sport 5001 -j DROP
echo "blackout from $(date +%s.%N)"
sleep 3
sudo iptables -D OUTPUT -o tap0 -p tcp --sport 5001 -j DROP
echo "blackout until $(date +%s.%N)"
wait $RNET || true
wait $SRV || true
cap_stop
grep -E "^rnc|tcp_(re|fast|time)" $OUT/bo-rnet.txt
echo "-- rnet's retransmissions in bursts: time of the first, its seq, how many"
rtx ch08-blackout-rnet | awk '{ if ($1 - p > 0.05) { if (n) print f, n; f = $1 " " $3; n = 0 }
  n++; p = $1 } END { print f, n }'
echo "-- the kernel sends; rnet's ACKs are dropped from 0.5 s to 3.5 s"
nstat_reset
cap ch08-blackout-kernel
$BIN/rnc -q --info -l 5002 -w 60 > $OUT/bo-k.txt 2>&1 &
RNET=$!
sleep 0.3
$REF connect 10.0.0.2 5002 send 3000000 > $OUT/bo-k-client.txt 2>&1 &
CLI=$!
sleep 0.5
sudo iptables -I INPUT -i tap0 -p tcp --sport 5002 -j DROP
echo "blackout from $(date +%s.%N)"
for i in 1 2 3 4 5 6; do sleep 0.5; ss -tino dst 10.0.0.2 | grep -o "timer:([^)]*)\|rto:[0-9]*\|backoff:[0-9]*\|cwnd:[0-9]*" | tr '\n' ' '; echo; done
sudo iptables -D INPUT -i tap0 -p tcp --sport 5002 -j DROP
echo "blackout until $(date +%s.%N)"
wait $CLI || true
wait $RNET || true
cap_stop
cat $OUT/bo-k-client.txt
grep "^rnc" $OUT/bo-k.txt
nstat_show
rtx ch08-blackout-kernel | head -12
fi
$L clear
# Leave tap0 as tap-up.sh made it (GSO_MAX_SEGS, 65535): chapter 9's
# silly-window demonstration needs the kernel's large packets.
sudo ip link set dev tap0 gso_max_segs 65535

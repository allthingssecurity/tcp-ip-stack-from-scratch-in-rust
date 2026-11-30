#!/bin/sh
# Chapter 7: sequence numbers.
#  1. ISNs: rnet connects to nginx three times from one port, one second
#     apart; the kernel holds the old connection in TIME-WAIT each time.
#     With RFC 9293's clock in the ISN the new SYN is ahead of the old
#     connection and the kernel accepts it; with a fixed ISN it is not;
#  2. wraparound: recho -t with an ISN 1000 bytes before 2^32 echoes 1 MB
#     for nc; the capture crosses zero;
#  3. RFC 5961 on the kernel: rblind's in-window RSTs, SYNs and old ACKs
#     against an echo server, and the kernel's counters;
#  4. RFC 5961 on rnet: hping3 sends the same guesses to recho -t, first
#     with the defences on, then with rfc5961=off.
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT; rm -f $OUT/*
BIN=../rnet/target/release
# The TCP of this chapter: no congestion window, SACK or timestamps
# (chapters 11 and 12 turn them on by default), and none of chapter 9's
# flow control (window scaling and a 256 KiB buffer, delayed ACKs,
# Nagle, SWS avoidance) or chapter 10's closing rules.
export RNET_TCP=cc=none,sack=off,timestamps=off,window_scale=off,recv_buf=65535,delayed_ack=off,nagle=off,sws=off,close_rst=off,tw_reuse=off
REF="python3 ../ref-kernel/reftool.py"
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sudo ss -K dst 10.0.0.2 > /dev/null 2>&1 || true
sudo tc qdisc del dev tap0 root 2>/dev/null || true
cap() { sudo tcpdump --immediate-mode -U -B 32768 -n -tt -S -i tap0 -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
show() { tcpdump -n -tt -S -r "$OUT/$1.pcap" 2>/dev/null; }
nstat_reset() { NSTAT_HISTORY=$OUT/nstat nstat -n; }
nstat_show() { NSTAT_HISTORY=$OUT/nstat nstat "$@" || true; }

echo "== 1: three connections from port 50000 to nginx, 1 s apart"
sudo systemctl start nginx
REQ='GET / HTTP/1.0\r\n\r\n'
for isn in clock fixed; do
  if [ $isn = clock ]; then T=""; else T="--tcp isn=1000"; fi
  # Each round starts with no TIME-WAIT left on the kernel's side for
  # port 50000 (60 s, plus the timer wheel's slack; at most 2 minutes).
  for i in $(seq 120); do
    ss -tan state time-wait '( dport = :50000 )' | grep -q . || break
    sleep 1
  done
  echo "-- ISN: $isn $T"
  cap ch07-isn-$isn
  $BIN/rnc -q --seed 7 $T -p 50000 -n 3 --gap 1000 --wait-eof -e "$REQ" \
    -w 20 10.0.0.1 80 2>&1 || echo "rnc exit status $?"
  echo "-- ss -tan state time-wait (the kernel's side)"
  ss -tan state time-wait '( dport = :50000 )' | cat
  cap_stop
  show ch07-isn-$isn
done
sudo systemctl stop nginx

echo "== 2: wraparound (recho -t --tcp isn=4294966296)"
head -c 1000000 /dev/urandom > $OUT/blob
cap ch07-wrap
$BIN/recho -t -q --tcp isn=4294966296 -w 6 > /dev/null &
RNET=$!
sleep 0.5
echo "-- nc sends 1000000 random bytes and reads them back"
nc -N 10.0.0.2 7 < $OUT/blob > $OUT/back
echo "$(wc -c < $OUT/back) bytes back; cmp: $(cmp $OUT/blob $OUT/back 2>&1 || true)"
md5sum < $OUT/back
md5sum < $OUT/blob
wait $RNET
cap_stop
echo "-- rnet's segments around 2^32"
show ch07-wrap | grep "10.0.0.2.7 >" | grep -B2 -A2 -E "seq 429496[0-9]+:[0-9]{1,6},"
echo "-- the kernel's ACKs around it"
show ch07-wrap | grep "> 10.0.0.2.7" | grep -B1 -A1 -E "ack [0-9]{1,6}," | head -4

echo "== 3: blind guesses against the kernel (rblind)"
$REF serve 5007 echo > $OUT/srv.txt 2>&1 &
SRV=$!
sleep 0.5
nstat_reset
cap ch07-blind-linux
$BIN/rblind -v 10.0.0.1 5007 > $OUT/rblind.txt 2>&1 || true
cap_stop
wait $SRV || true
grep "^rblind" $OUT/rblind.txt
echo "-- nstat (kernel counters that moved)"
nstat_show | grep -E "Challenge|Rst|OutOfWindow|TCPAckSkipped|OFODrop|TcpExtTCPACKSkippedChallenge|Ext.*Reset" || true
cat $OUT/srv.txt
show ch07-blind-linux

echo "== 4: blind guesses against rnet (hping3 from the kernel's side)"
for mode in on off; do
  echo "-- recho -t --tcp rfc5961=$mode"
  cap ch07-blind-rnet-$mode
  $BIN/recho -t -q --stats --tcp rfc5961=$mode -w 9 > $OUT/recho-$mode.txt &
  RNET=$!
  sleep 0.5
  (echo hello; sleep 6) | nc -N 10.0.0.2 7 > $OUT/nc-$mode.txt 2>&1 &
  sleep 1
  # nc's port, and rnet's RCV.NXT: where nc's "hello" ended.
  LINE=$(tcpdump -n -S -r $OUT/ch07-blind-rnet-$mode.pcap \
    'dst port 7 and tcp[tcpflags] & tcp-push != 0' 2>/dev/null | head -1)
  PORT=$(echo "$LINE" | sed -E 's/.*10\.0\.0\.1\.([0-9]+) > .*/\1/')
  NXT=$(echo "$LINE" | sed -E 's/.*seq [0-9]+:([0-9]+),.*/\1/')
  echo "nc's port: $PORT, rnet's RCV.NXT: $NXT"
  H="sudo hping3 -q -k -s $PORT -p 7 -w 64240"
  echo "-- 1 RST at RCV.NXT + 1000"
  $H -c 1 -R -M $((NXT + 1000)) 10.0.0.2 2>&1 | grep -E "packets" || true
  sleep 0.5
  echo "-- 1 SYN at RCV.NXT + 5"
  $H -c 1 -S -M $((NXT + 5)) 10.0.0.2 2>&1 | grep -E "packets" || true
  sleep 0.5
  echo "-- 30 RSTs at RCV.NXT + 1000, 10 ms apart"
  $H -c 30 -i u10000 -R -M $((NXT + 1000)) 10.0.0.2 2>&1 | grep -E "packets" || true
  sleep 0.5
  echo "-- 1 RST at RCV.NXT"
  $H -c 1 -R -M $NXT 10.0.0.2 2>&1 | grep -E "packets" || true
  wait $RNET || true
  cap_stop
  echo "-- nc's output"
  cat $OUT/nc-$mode.txt
  grep -E "tcp_|counters" $OUT/recho-$mode.txt
  echo "-- capture (from nc's hello on, the 30-RST burst shortened)"
  show ch07-blind-rnet-$mode | sed -n '/length 6$/,$p' |
    awk '/Flags \[R\]/ {r++} !(/Flags \[R\]/ && r > 4 && r < 30) {print}'
  sleep 1
done

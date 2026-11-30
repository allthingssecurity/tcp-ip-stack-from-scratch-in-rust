#!/bin/sh
# Chapter 10: closing connections between rnet and the kernel's stack.
# kwatch.py samples the kernel's `ss -tino` every 5 ms and prints each
# state change; rflow --states prints rnet's.
#  1. the kernel closes first (netem delays what the kernel sends by
#     50 ms, so its FIN-WAIT-1 lasts long enough to see);
#  2. rnet closes first (netem delays what rnet sends by 50 ms: the
#     kernel's LAST-ACK);
#  3. half-close, both ways;
#  4. a simultaneous close: 100 ms each way, both FINs cross: CLOSING;
#  5. close with unread data: RST, both ways; then rnet with
#     --tcp close_rst=off;
#  6. data after close: rnet closes while the kernel still sends;
#  7. abort (SO_LINGER {1, 0}) from rnet;
#  8. TIME-WAIT at work: rnet's last ACK is lost, the kernel sends its
#     FIN again; then the same with rnet's --tcp time_wait=0;
#  9. a new SYN while rnet holds TIME-WAIT (RFC 6191): curl twice from
#     port 50000 to rnc --http; with rnet's tw_reuse, then without (an
#     ACK for the old connection, the kernel's RST, its SYN again);
# 10. port reuse: the kernel's TIME-WAIT keeps nc from reusing its
#     port; rnet's keeps rnc from reusing its own;
# 11. rnet's TIME-WAIT, start to end (60 s).
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT; rm -f $OUT/*
BIN=../rnet/target/release
REF="python3 ../ref-kernel/reftool.py"
L="sh ../ch08-retransmit/lossy.sh"
W="python3 kwatch.py"
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sudo ss -K dst 10.0.0.2 > /dev/null 2>&1 || true
pkill -f "ref-kernel/reftool.py serve" || true
$L clear
cap() { sudo tcpdump --immediate-mode -U -B 32768 -n -tt -S -s 128 -i tap0 -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
show() { tcpdump -n -tt -S -r "$OUT/$1.pcap" 2>/dev/null; }
nstat_reset() { NSTAT_HISTORY=$OUT/nstat nstat -n; }
nstat_show() { NSTAT_HISTORY=$OUT/nstat nstat 2>/dev/null |
  grep -E "Rst|Reset|Abort|TW|Linger" || true; }

echo "== settings"
sysctl net.ipv4.tcp_fin_timeout net.ipv4.tcp_tw_reuse net.ipv4.tcp_rfc1337 net.ipv4.tcp_max_tw_buckets

echo "== 1: the kernel closes first (its segments 50 ms late)"
$L out delay 50ms
$BIN/rflow --states --linger 1 serve 5012 echo > $OUT/s1-rnet.txt 2>&1 &
RNET=$!
sleep 0.3
cap ch10-kclose
$W 5012 3 > $OUT/s1-ss.txt &
WATCH=$!
$REF connect 10.0.0.2 5012 hold 0.5 > $OUT/s1-cli.txt 2>&1
wait $RNET || true
wait $WATCH || true
cap_stop
$L clear
cat $OUT/s1-cli.txt $OUT/s1-rnet.txt
echo "-- the kernel's ss -tino, at each change"
cat $OUT/s1-ss.txt
show ch10-kclose

echo "== 2: rnet closes first (its segments 50 ms late)"
$L in delay 50ms
$REF serve 5013 echo > $OUT/s2-srv.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch10-rclose
$W 5013 3 > $OUT/s2-ss.txt &
WATCH=$!
$BIN/rflow --states --linger 1 connect 10.0.0.1 5013 hold 0.5 > $OUT/s2-rnet.txt 2>&1 &
RNET=$!
wait $SRV || true
wait $RNET || true
wait $WATCH || true
cap_stop
$L clear
cat $OUT/s2-srv.txt $OUT/s2-rnet.txt
echo "-- the kernel's ss -tino, at each change"
cat $OUT/s2-ss.txt
show ch10-rclose

echo "== 3: half-close"
echo "-- the kernel half-closes, rnet sends for one more second"
$BIN/rflow --states serve 5014 halfclose 1 > $OUT/s3a-rnet.txt 2>&1 &
RNET=$!
sleep 0.3
cap ch10-half-k
$W 5014 2 > $OUT/s3a-ss.txt &
WATCH=$!
$REF connect 10.0.0.2 5014 halfclose 1 > $OUT/s3a-cli.txt 2>&1
wait $RNET || true
wait $WATCH || true
cap_stop
cat $OUT/s3a-cli.txt $OUT/s3a-rnet.txt
echo "-- the kernel's ss -tino, at each change"
cat $OUT/s3a-ss.txt
show ch10-half-k
echo "-- rnet half-closes, the kernel sends for one more second"
$REF serve 5015 halfclose 1 > $OUT/s3b-srv.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch10-half-r
$W 5015 2 > $OUT/s3b-ss.txt &
WATCH=$!
$BIN/rflow --states --linger 0.2 connect 10.0.0.1 5015 halfclose 1 > $OUT/s3b-rnet.txt 2>&1
wait $SRV || true
wait $WATCH || true
cap_stop
cat $OUT/s3b-srv.txt $OUT/s3b-rnet.txt
echo "-- the kernel's ss -tino, at each change"
cat $OUT/s3b-ss.txt
show ch10-half-r

echo "== 4: simultaneous close (100 ms each way)"
$L out delay 100ms
$L in delay 100ms
$BIN/rflow --states --linger 1 serve 5016 holdecho 0.6 > $OUT/s4-rnet.txt 2>&1 &
RNET=$!
sleep 0.3
cap ch10-simclose
$W 5016 3 > $OUT/s4-ss.txt &
WATCH=$!
$REF connect 10.0.0.2 5016 hold 0.5 > $OUT/s4-cli.txt 2>&1
wait $RNET || true
wait $WATCH || true
cap_stop
$L clear
cat $OUT/s4-cli.txt $OUT/s4-rnet.txt
echo "-- the kernel's ss -tino, at each change"
cat $OUT/s4-ss.txt
show ch10-simclose

echo "== 5: close with unread data"
echo "-- rnet closes with 1000 bytes unread"
$BIN/rflow --stats serve 5017 unread 0.5 > $OUT/s5a-rnet.txt 2>&1 &
RNET=$!
sleep 0.3
cap ch10-unread-r
nstat_reset
$REF connect 10.0.0.2 5017 readreset > $OUT/s5a-cli.txt 2>&1
wait $RNET || true
cap_stop
cat $OUT/s5a-cli.txt
grep -E "^\[|abort" $OUT/s5a-rnet.txt
show ch10-unread-r
echo "-- the kernel closes with 1000 bytes unread"
$REF serve 5018 unread 0.5 > $OUT/s5b-srv.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch10-unread-k
nstat_reset
$BIN/rflow connect 10.0.0.1 5018 readreset > $OUT/s5b-rnet.txt 2>&1 || true
wait $SRV || true
cap_stop
cat $OUT/s5b-srv.txt $OUT/s5b-rnet.txt
nstat_show
show ch10-unread-k
echo "-- rnet closes with 1000 bytes unread, --tcp close_rst=off"
$BIN/rflow --tcp close_rst=off serve 5019 unread 0.5 > $OUT/s5c-rnet.txt 2>&1 &
RNET=$!
sleep 0.3
cap ch10-unread-off
$REF connect 10.0.0.2 5019 readreset > $OUT/s5c-cli.txt 2>&1
wait $RNET || true
cap_stop
cat $OUT/s5c-cli.txt
show ch10-unread-off

echo "== 6: data after close: rnet reads for 0.2 s, closes, data still comes"
# --linger 1: if rnet's window was shut when it closed, the kernel's next
# data comes only after the FIN reopens it; the stack must still be there
# to answer it with a RST, or the kernel retransmits for 15 minutes.
$BIN/rflow --stats --linger 1 serve 5020 closeafter 0.2 > $OUT/s6-rnet.txt 2>&1 &
RNET=$!
sleep 0.3
cap ch10-afterclose
nstat_reset
$REF connect 10.0.0.2 5020 send 50000000 > $OUT/s6-cli.txt 2>&1 || true
wait $RNET || true
cap_stop
cat $OUT/s6-cli.txt
grep -E "^\[|abort" $OUT/s6-rnet.txt
nstat_show
show ch10-afterclose | grep -E "F|R" | grep -v "length 1448" | tail -6

echo "== 7: rnet aborts (SO_LINGER {1, 0})"
$REF serve 5021 sink > $OUT/s7-srv.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch10-abort
$BIN/rflow connect 10.0.0.1 5021 linger0 > $OUT/s7-rnet.txt 2>&1 || true
wait $SRV || true
cap_stop
cat $OUT/s7-srv.txt $OUT/s7-rnet.txt
show ch10-abort

echo "== 8: rnet's last ACK is lost; the kernel sends its FIN again"
# Drops the first pure ACK (52 bytes: header and timestamps) rnet sends
# to port 5022 once the rule is in: the ACK of the kernel's FIN.
drop_last_ack() {
  sudo nft add table ip ch10
  sudo nft add chain ip ch10 pre "{ type filter hook prerouting priority -300; }"
  sudo nft add rule ip ch10 pre iif tap0 ip saddr 10.0.0.2 tcp dport 5022 \
    tcp flags == ack ip length 52 numgen inc mod 100000 0 counter drop
}
for tw in default 0; do
  t=; [ $tw = 0 ] && t="--tcp time_wait=0"
  echo "-- rnet ${t:-with TIME-WAIT}"
  $REF serve 5022 echo > $OUT/s8-srv-$tw.txt 2>&1 &
  SRV=$!
  sleep 0.3
  cap ch10-lastack-$tw
  $W 5022 2 > $OUT/s8-ss-$tw.txt &
  WATCH=$!
  $BIN/rflow --states --stats --linger 1.5 $t connect 10.0.0.1 5022 hold 1 > $OUT/s8-rnet-$tw.txt 2>&1 &
  RNET=$!
  # Once the connection is up and the echo is done (a first ARP request
  # can be lost and delay the SYN by a second), drop the next pure ACK.
  for i in $(seq 500); do
    ss -tn state established "( sport = :5022 )" | grep -q 10.0.0.2 && break
    sleep 0.01
  done
  sleep 0.2
  drop_last_ack
  wait $RNET || true
  wait $SRV || true
  wait $WATCH || true
  cap_stop
  sudo nft list table ip ch10 | grep -o "counter packets [0-9]*"
  sudo nft delete table ip ch10
  grep -E "rnet:|tcp_rst|tcp_no_socket" $OUT/s8-rnet-$tw.txt
  echo "-- the kernel's ss -tino, at each change"
  cat $OUT/s8-ss-$tw.txt
  show ch10-lastack-$tw | tail -6
done

echo "== 9: a new SYN while rnet holds TIME-WAIT: curl from port 50000, twice"
for reuse in on off; do
  echo "-- rnet --tcp tw_reuse=$reuse"
  $BIN/rnc --stats --tcp tw_reuse=$reuse -k -l 8080 --http -w 5 > $OUT/s9-rnet-$reuse.txt 2>&1 &
  RNET=$!
  sleep 0.3
  cap ch10-reuse-$reuse
  for i in 1 2; do
    curl -s -o /dev/null --local-port 50000 -w "curl $i: connect %{time_connect} s, total %{time_total} s\n" http://10.0.0.2:8080/ || true
    sleep 0.5
  done
  wait $RNET || true
  cap_stop
  grep -E "tw_reused|challenge|rst" $OUT/s9-rnet-$reuse.txt || true
  show ch10-reuse-$reuse | grep -E "Flags \[(S|S\.|R|R\.)\]|Flags \[\.\], ack [0-9]+, win [0-9]+, options \[[^]]*\], length 0$" | awk 'NR > 3' | head -8
done

echo "== 10: port reuse"
echo "-- the kernel closes first, twice from port 50001 (nc -N)"
for i in 1 2; do
  $BIN/rflow serve 5023 sink > $OUT/s10-rnet-$i.txt 2>&1 &
  RNET=$!
  sleep 0.3
  echo hello | nc -N -p 50001 10.0.0.2 5023 2>&1 || echo "nc exit status $?"
  sleep 0.3
  kill $RNET 2>/dev/null || true
  wait $RNET 2>/dev/null || true
  echo "   ss -tano state time-wait sport = :50001"
  ss -tano state time-wait sport = :50001 | sed 1d
done
echo "-- rnet closes first, twice from port 50002 (rnc -p 50002 -n 2)"
nc -lk 5024 > /dev/null &
NC=$!
sleep 0.3
$BIN/rnc -p 50002 -n 2 --gap 500 -e "hello" -w 5 10.0.0.1 5024 2>&1 || echo "rnc exit status $?"
kill $NC 2>/dev/null || true

echo "== 11: rnet's TIME-WAIT runs its 60 s"
$REF serve 5025 echo > $OUT/s11-srv.txt 2>&1 &
SRV=$!
sleep 0.3
$BIN/rflow --states --linger 62 connect 10.0.0.1 5025 hold 0.2 2>&1 | grep -E "rnet:|closed"
wait $SRV || true

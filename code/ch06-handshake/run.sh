#!/bin/sh
# Chapter 6: opening TCP connections between rnet and the kernel's stack.
#  1. nc connects to recho -t: handshake, echo, close; the kernel's view
#     (ss, and its state changes through bpftrace) next to rnet's trace;
#  2. curl fetches a page from rnc --http;
#  3. rnc fetches nginx's page from the kernel's side;
#  4. closed ports, both ways: RST and "connection refused";
#  5. SYNs nobody answers: rnet's retries and its timeout;
#  6. a simultaneous open with the kernel: netem delays the kernel's
#     segments by 400 ms, rnc connects 300 ms after starting and
#     simopen.py about 100 ms after rnc starts, so the two SYNs cross
#     (rnc is given the kernel's MAC: no ARP exchange shifts its SYN);
#  7. the same, then rnet sends 300000 bytes (the delay goes once the
#     connection is open): the window the kernel advertises after a
#     simultaneous open with a peer that offers no window scaling.
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT; rm -f $OUT/*
BIN=../rnet/target/release
# The TCP of this chapter: no congestion window, SACK or timestamps
# (chapters 11 and 12 turn them on by default), and none of chapter 9's
# flow control (window scaling and a 256 KiB buffer, delayed ACKs,
# Nagle, SWS avoidance) or chapter 10's closing rules.
export RNET_TCP=cc=none,sack=off,timestamps=off,window_scale=off,recv_buf=65535,delayed_ack=off,nagle=off,sws=off,close_rst=off,tw_reuse=off
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sudo ss -K dst 10.0.0.2 > /dev/null 2>&1 || true
sudo tc qdisc del dev tap0 root 2>/dev/null || true
cap() { sudo tcpdump --immediate-mode -U -B 32768 -n -tt -S -i tap0 -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
show() { tcpdump -n -tt -S -r "$OUT/$1.pcap" 2>/dev/null; }
states() { grep " 10\.0\.0\." "$1" || true; }

echo "== 1: nc 10.0.0.2 7 (recho -t)"
cap ch06-echo
sudo bpftrace states.bt > $OUT/bt1.txt 2>&1 &
sleep 4
$BIN/recho -t -v -w 4 > $OUT/recho.txt &
RNET=$!
sleep 0.5
echo "-- (echo hello; sleep 1) | nc -N 10.0.0.2 7"
(echo hello; sleep 1) | nc -N 10.0.0.2 7 &
sleep 0.5
echo "-- ss -tino dst 10.0.0.2 (the kernel's side, while connected)"
ss -tino dst 10.0.0.2
wait $RNET
sudo pkill -INT -x bpftrace || true
cap_stop
echo "-- recho -t -v"
cat $OUT/recho.txt
echo "-- bpftrace states.bt (the kernel's state changes)"
states $OUT/bt1.txt
echo "-- tcpdump -n -tt -S -r ch06-echo.pcap"
show ch06-echo

echo "== 2: curl http://10.0.0.2:8080/ (rnc -l 8080 --http)"
cap ch06-curl
$BIN/rnc -v --info -l 8080 --http -w 5 > $OUT/rnc-http.txt 2>&1 &
RNET=$!
sleep 0.5
curl -sS -v http://10.0.0.2:8080/ 2>&1 | grep -v "^\* *Trying"
wait $RNET || true
cap_stop
cat $OUT/rnc-http.txt
show ch06-curl

echo "== 3: rnc 10.0.0.1 80 (nginx on the kernel's side)"
sudo systemctl start nginx
cap ch06-nginx
printf 'GET / HTTP/1.1\r\nHost: 10.0.0.1\r\nConnection: close\r\n\r\n' |
  $BIN/rnc -v --info -w 5 10.0.0.1 80 > $OUT/rnc-nginx.txt 2>&1 || true
cap_stop
sudo systemctl stop nginx
grep -v "^[0-9]" $OUT/rnc-nginx.txt | head -12
echo ...
grep "^[0-9]" $OUT/rnc-nginx.txt
show ch06-nginx

echo "== 4: closed ports"
cap ch06-closed
echo "-- rnc 10.0.0.1 9 (nothing listens on the kernel's port 9)"
$BIN/rnc -v -w 3 10.0.0.1 9 < /dev/null 2>&1 || echo "rnc exit status $?"
$BIN/recho -t -q -w 2 > /dev/null &
RNET=$!
sleep 0.5
echo "-- nc -zv 10.0.0.2 9 (recho listens on 7 only)"
nc -zv -w 1 10.0.0.2 9 2>&1 || echo "nc exit status $?"
wait $RNET
cap_stop
show ch06-closed

echo "== 5: SYNs that nobody answers"
sudo iptables -I INPUT -i tap0 -p tcp --dport 9999 -j DROP
cap ch06-synretry
date +%s.%N
$BIN/rnc -v -w 200 10.0.0.1 9999 < /dev/null 2>&1 || echo "rnc exit status $?"
date +%s.%N
sudo iptables -D INPUT -i tap0 -p tcp --dport 9999 -j DROP
cap_stop
show ch06-synretry

echo "== 6: simultaneous open (netem delay 400ms on the kernel's side)"
sudo ip neigh replace 10.0.0.2 lladdr 02:00:00:00:00:02 dev tap0 nud permanent
sudo tc qdisc add dev tap0 root netem delay 400ms
tc qdisc show dev tap0
cap ch06-simopen
sudo bpftrace states.bt > $OUT/bt6.txt 2>&1 &
sleep 4
echo "rnet says hello" | $BIN/rnc -v -w 5 --gw-mac 02:00:00:00:00:01 --wait 300 \
  -p 6001 10.0.0.1 6000 \
  > $OUT/rnc-simopen.txt 2>&1 &
RNET=$!
sleep 0.1
python3 simopen.py 6000 10.0.0.2 6001
wait $RNET || true
sudo pkill -INT -x bpftrace || true
cap_stop
sudo tc qdisc del dev tap0 root
sudo ip neigh del 10.0.0.2 dev tap0
cat $OUT/rnc-simopen.txt
echo "-- the kernel's state changes"
states $OUT/bt6.txt
show ch06-simopen

echo "== 7: simultaneous open, then 300000 bytes from rnet"
sudo ip neigh replace 10.0.0.2 lladdr 02:00:00:00:00:02 dev tap0 nud permanent
sudo tc qdisc add dev tap0 root netem delay 400ms
cap ch06-simwin
$BIN/rnc -q --info -s 300000 -w 30 --gw-mac 02:00:00:00:00:01 --wait 300 \
  -p 6003 10.0.0.1 6002 \
  > $OUT/rnc-simwin.txt 2>&1 &
RNET=$!
sleep 0.1
python3 simopen.py 6002 10.0.0.2 6003 &
PY=$!
sleep 0.9
# No new delay from here on; what netem holds still leaves on time.
sudo tc qdisc change dev tap0 root netem delay 0ms
wait $PY
wait $RNET || true
cap_stop
sudo tc qdisc del dev tap0 root
sudo ip neigh del 10.0.0.2 dev tap0
grep "^rnc" $OUT/rnc-simwin.txt
show ch06-simwin | head -12
echo ...
# 78 is what an e2-standard-2 shows (wscale 10); a machine with less
# memory offers a smaller wscale and other windows (chapter 6.10).
show ch06-simwin | grep -m 1 -B 3 "length 78$" || true
show ch06-simwin | grep -m 3 -A 2 "10.0.0.1.6002 > .*win 7[0-9], length 0$" | tail -3
echo "-- rnet's data segments by size (bytes: count)"
show ch06-simwin | grep "10.0.0.2.6003 >" | grep -o "length [0-9]*" |
  sort | uniq -c | sort -rn | awk '$3 > 0 {print "  " $3 ": " $1}'
echo "-- the same 300000 bytes over an ordinary open (rnc connects)"
python3 ../ref-kernel/reftool.py serve 6004 sink > $OUT/sink7.txt 2>&1 &
SRV=$!
sleep 0.3
cap ch06-normal
$BIN/rnc -q --info -s 300000 -w 30 10.0.0.1 6004 > $OUT/rnc-normal.txt 2>&1 || true
wait $SRV || true
cap_stop
grep "^rnc" $OUT/rnc-normal.txt
grep "server:" $OUT/sink7.txt | grep -v listening
show ch06-normal | grep -m 2 "10.0.0.1.6004 > .*length 0$"
echo "-- rnet's data segments by size (bytes: count)"
show ch06-normal | grep "> 10.0.0.1.6004" | grep -o "length [0-9]*" |
  sort | uniq -c | sort -rn | awk '$3 > 0 {print "  " $3 ": " $1}'

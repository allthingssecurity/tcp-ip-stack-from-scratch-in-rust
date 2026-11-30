#!/bin/sh
# Chapter 13: rhttpd and kvring, async servers on rnet, against the
# clients everyone uses. Run it on the e2-micro (the measurements are
# bench.sh's, on e2-standard-2).
#  1. curl: a request, HEAD, a 404, two requests on one connection, and
#     1 MiB compared byte for byte with what the server should send;
#  2. three requests pipelined in one segment (printf | nc): the capture
#     shows the three answers leaving in one segment;
#  3. requests rhttpd refuses: no Host, a chunked body;
#  4. h2load in HTTP/1.1 mode, 16 requests pipelined per connection, and a
#     short wrk run: every answer a 200;
#  5. redis-cli: PING, SET, GET, INCR, DEL; a short redis-benchmark;
#  6. the RESP header that made the io_uring book's kvcore abort.
# TCP switches: TCP=k=v,... (rnet's --tcp), passed to both servers.
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT; rm -f $OUT/*.txt $OUT/*.pcap
BIN=../rnet/target/release
# Nagle off, as nginx has it on keep-alive connections (tcp_nodelay on);
# with it on, pipelined answers wait for the kernel's delayed ACK, 40 ms
# (stall.sh shows it; chapter 9 explains it). Delayed ACK as Linux's.
TCP=${TCP:-nagle=off,delayed_ack=40ms}
TCPOPT="--tcp $TCP"
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
cap() { sudo tcpdump --immediate-mode -U -n -tt -S -s 256 -i tap0 \
  -w "$OUT/$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
show() { tcpdump -n -tt -S -r "$OUT/$1.pcap" 2>/dev/null; }
U=http://10.0.0.2

echo "== 1: curl against rhttpd on rnet"
$BIN/rhttpd --seed 1 -w 30 --stats $TCPOPT > $OUT/rhttpd.txt 2>&1 &
SRV=$!
sleep 0.5
echo "-- curl -si $U/"
curl -si $U/ | tr -d '\r'
echo "-- curl -sI $U/1k"
curl -sI $U/1k | tr -d '\r'
echo "-- curl -s -o /dev/null -w '%{http_code} %{size_download}' $U/nope"
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' $U/nope
echo "-- curl -sv $U/ $U/1k (two requests, one connection)"
curl -sv -o /dev/null -o /dev/null $U/ $U/1k 2>&1 | tr -d '\r' |
  grep -E "^\* (Connected|Re-using|Connection #)|^< (HTTP|Content-Length)"
echo "-- 1 MiB: sha256 of what came, and of what should have come"
curl -s $U/1m | sha256sum
python3 -c 'import sys; b = bytes(97 + i % 26 for i in range(1 << 20));
sys.stdout.buffer.write(b[:-1] + b"\n")' | sha256sum

echo "== 2: three requests in one segment"
cap ch13-pipeline
printf 'GET / HTTP/1.1\r\nHost: a\r\n\r\nGET /1k HTTP/1.1\r\nHost: a\r\n\r\nGET /nope HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n' |
  nc -q 1 10.0.0.2 80 | tr -d '\r' | grep -a -E "^HTTP|^Content-Length|^Connection"
cap_stop
show ch13-pipeline

echo "== 3: requests rhttpd refuses"
printf 'GET / HTTP/1.1\r\n\r\n' | nc -q 1 10.0.0.2 80 | head -1
printf 'POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n' |
  nc -q 1 10.0.0.2 80 | head -1

echo "== 4: h2load (HTTP/1.1, 16 pipelined per connection) and wrk"
h2load --h1 -n 20000 -c 10 -m 16 $U/ | grep -E "^(finished|requests|status)"
wrk -t1 -c10 -d2s $U/ | grep -E "requests in|Requests/sec|Non-2xx" || true
wait $SRV
cat $OUT/rhttpd.txt

echo "== 5: redis-cli and redis-benchmark against kvring on rnet"
$BIN/kvring --seed 1 -w 30 --stats $TCPOPT > $OUT/kvring.txt 2>&1 &
SRV=$!
sleep 0.5
R="redis-cli -h 10.0.0.2"
for c in "PING" "SET greeting hello" "GET greeting" "INCR visits" \
         "INCR visits" "DEL greeting" "GET greeting" "GET visits"; do
  echo "\$ redis-cli -h 10.0.0.2 $c"
  $R $c
done
# -q prints progress lines ending in CR; keep each test's last line.
redis-benchmark -h 10.0.0.2 -q -n 20000 -c 10 -t ping,set,get,incr |
  tr '\r' '\n' | grep "per second"

echo "== 6: *99999999999999 (a count kvcore believed)"
printf '*99999999999999\r\n' | nc -q 2 10.0.0.2 6379
$R PING
$R SHUTDOWN || true
wait $SRV
cat $OUT/kvring.txt

#!/bin/sh
# Chapter 16: rginx on rnet over tap0, checked with the clients everyone
# uses. One VM; the reader runs it on the e2-micro.
#  1. curl: a file, HEAD, a 404, an escaped name, two requests on one
#     connection, 1 MiB compared with the file, the status page;
#  2. five requests pipelined in one segment, files and /kv/ mixed: the
#     capture shows the answers leaving together, in order;
#  3. the proxy to kvring-k (the kernel's stack): a value, a missing key,
#     a 16 KiB binary value;
#  4. the proxy to kvring on rnet (tap1, through the kernel's
#     forwarding): two requests, one pooled upstream connection;
#  5. an upstream that is not there: 502;
#  6. requests rginx refuses: garbage, HTTP/2.0, POST, no Host, a header
#     too large;
#  7. worker_connections 4: the fifth connection gets a 503;
#  8. keepalive_requests 3: the third answer closes the connection;
#  9. h2load and wrk, files and /kv/: every answer counted on both sides.
# rginx gets a random seed: with a fixed one, each new process would pick
# the same ports for its upstream connections, and the kernel may still
# hold the last process's (warstories-ch16.md, story 1).
# TCP switches for kvring on rnet: TCP=k=v,... (rginx turns Nagle off on
# its own connections, as nginx's tcp_nodelay does).
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT; rm -f $OUT/run-*.txt $OUT/run-*.pcap
BIN=../rnet/target/release
TCP=${TCP:-nagle=off,delayed_ack=40ms}
U=http://10.0.0.2
KVNET="--dev tap1 --ip 10.0.2.2 --gw 10.0.2.1 --mac 02:00:00:00:02:02"

echo "== 0: the site, tap0 for rginx, tap1 for kvring on rnet"
sh mkwww.sh www
sh ../lab/tap-up.sh >/dev/null
sh ../lab/tap-up.sh tap1 10.0.2.1/24 >/dev/null
sudo ip neigh flush dev tap0
sudo sysctl -qw net.ipv4.ip_forward=1
pkill -x kvring-k 2>/dev/null || true
$BIN/kvring-k 10.0.0.1:6379 > $OUT/run-kvring-k.txt 2>&1 &
KK=$!
$BIN/kvring --seed 2 $KVNET -w 120 --tcp "$TCP" > $OUT/run-kvring.txt 2>&1 &
KR=$!
sleep 0.5

cap() { sudo tcpdump --immediate-mode -U -n -tt -S -s 256 -i "$2" \
  -w "$OUT/run-$1.pcap" tcp 2>/dev/null & sleep 1; }
cap_stop() { sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5; }
show() { tcpdump -n -tt -S -r "$OUT/run-$1.pcap" 2>/dev/null; }
# start NAME [rginx options]: rginx in the background, its output in a file
start() {
  n=$1; shift
  $BIN/rginx -c rginx.conf --stats "$@" > "$OUT/run-$n.txt" 2>&1 &
  RG=$!
  sleep 0.5
}
# stop NAME: the status page, then rginx's own lines
stop() {
  echo "-- curl -s $U/rginx_status"
  curl -s $U/rginx_status
  kill $RG; wait $RG 2>/dev/null || true
  grep -E "^rginx" "$OUT/run-$1.txt"
}

echo "== 1: curl against rginx on rnet"
start curl
echo "-- curl -si $U/small.txt"
curl -si $U/small.txt | tr -d '\r'
echo "-- curl -sI $U/"
curl -sI $U/ | tr -d '\r'
echo "-- curl -s -o /dev/null -w '%{http_code} %{size_download}' $U/nope"
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' $U/nope
echo "-- curl -s '$U/sub/a%20b.txt'"
curl -s "$U/sub/a%20b.txt"
echo "-- curl -sv $U/ $U/16k.bin (two requests, one connection)"
curl -sv -o /dev/null -o /dev/null $U/ $U/16k.bin 2>&1 | tr -d '\r' |
  grep -E "^\* (Connected|Re-using|Connection #)|^< (HTTP|Content-Length)"
echo "-- 1 MiB: sha256 of what came, and of the file"
curl -s $U/1m.bin | sha256sum
sha256sum < www/1m.bin
stop curl

echo "== 2: five requests in one segment, files and /kv/ mixed"
redis-cli -h 10.0.0.1 SET greeting hello
start pipeline
cap pipeline tap0
H='HTTP/1.1\r\nHost: a\r\n'
printf "GET /small.txt $H\r\nGET /kv/greeting $H\r\nGET /kv/nope $H\r\n\
HEAD /16k.bin $H\r\nGET /nope ${H}Connection: close\r\n\r\n" |
  nc -q 1 10.0.0.2 80 | tr -d '\r' |
  grep -a -E "^HTTP|^Content-Length|^Connection|^hello"
cap_stop
show pipeline
stop pipeline

echo "== 3: the proxy to kvring-k on the kernel's stack"
start proxy-k
redis-cli -h 10.0.0.1 -x SET blob < www/16k.bin
for k in greeting nope "a%20key" ""; do
  echo "-- curl -s -w ' %{http_code}' $U/kv/$k"
  curl -s -w ' %{http_code}\n' "$U/kv/$k" | tr -d '\r'
done
echo "-- 16 KiB value: sha256 of what came, and of the file"
curl -s $U/kv/blob | sha256sum
sha256sum < www/16k.bin
stop proxy-k

echo "== 4: the proxy to kvring on rnet (tap1, the kernel forwarding)"
redis-cli -h 10.0.2.2 SET greeting "hello from rnet"
start proxy-rnet --kv 10.0.2.2:6379 --pool 2
cap upstream tap1
for i in 1 2; do
  echo "-- curl -s $U/kv/greeting"
  curl -s $U/kv/greeting; echo
done
cap_stop
show upstream
stop proxy-rnet

echo "== 5: an upstream that is not there"
start proxy-down --kv 10.0.0.1:6390
echo "-- curl -s -w ' %{http_code}' $U/kv/greeting"
curl -s -w ' %{http_code}\n' $U/kv/greeting
stop proxy-down

echo "== 6: requests rginx refuses"
start refuse
for r in 'garbage\r\n\r\n' 'GET / HTTP/2.0\r\n\r\n' \
    'POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi' \
    'GET / HTTP/1.1\r\n\r\n'; do
  printf '%s\n' "-- printf '$r' | nc"
  printf "$r" | nc -q 1 10.0.0.2 80 | head -1
done
echo "-- a 9000-byte header"
python3 -c 'import sys; sys.stdout.write("GET / HTTP/1.1\r\nHost: a\r\nX: "
  + "a" * 9000 + "\r\n\r\n")' | nc -q 1 10.0.0.2 80 | head -1
stop refuse

echo "== 7: worker_connections 4, five connections"
start limit --set "worker_connections 4"
python3 -c 'import socket, time
s = [socket.create_connection(("10.0.0.2", 80)) for _ in range(4)]
time.sleep(3)' &
HOLD=$!
sleep 1
echo "-- curl -s -w ' %{http_code}' $U/small.txt (four held open)"
curl -s -w ' %{http_code}\n' $U/small.txt
wait $HOLD
sleep 0.5
echo "-- curl -s -w ' %{http_code}' $U/small.txt (released)"
curl -s -w ' %{http_code}\n' $U/small.txt
stop limit

echo "== 8: keepalive_requests 3, five requests pipelined"
start kreq --set "keepalive_requests 3"
printf 'GET /small.txt HTTP/1.1\r\nHost: a\r\n\r\n%.0s' 1 2 3 4 5 |
  nc -q 1 10.0.0.2 80 | tr -d '\r' | grep -a -E "^HTTP|^Connection"
stop kreq

echo "== 9: h2load (16 pipelined per connection) and wrk"
$BIN/rginx -c rginx.conf --stats -w 40 > $OUT/run-load.txt 2>&1 &
RG=$!
sleep 0.5
for p in /small.txt /kv/greeting; do
  echo "-- h2load --h1 -n 20000 -c 10 -m 16 $U$p"
  h2load --h1 -n 20000 -c 10 -m 16 $U$p | grep -E "^(finished|requests)"
done
for p in /small.txt /16k.bin /kv/greeting; do
  echo "-- wrk -t2 -c50 -d5s $U$p"
  wrk -t2 -c50 -d5s $U$p |
    grep -E "requests in|Requests/sec|Non-2xx|Socket errors" || true
done
wait $RG
cat $OUT/run-load.txt

redis-cli -h 10.0.2.2 SHUTDOWN 2>/dev/null || true
wait $KR || true
grep -E "^kvring" $OUT/run-kvring.txt
kill $KK 2>/dev/null || true
sudo sysctl -qw net.ipv4.ip_forward=0

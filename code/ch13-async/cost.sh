#!/bin/sh
# Where a request's time goes on the TAP path. rhttpd on CPU 1 under
# wrk -t1 -c50 (CPU 0) for 12 s:
#  1. perf stat counts rhttpd's system calls for 5 s in the middle;
#     wrk counts requests and rnet counts frames, so the script prints
#     system calls and frames per request;
#  2. a second run under perf record: rhttpd's samples by symbol, with
#     the kernel functions a TAP write and read run inside our process.
# Then the same capture for nginx in k13, for its pipelined answers.
# Usage: sh cost.sh
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
TCP=${TCP:-nagle=off,delayed_ack=40ms}
sh ../lab/tap-up.sh >/dev/null
URL=http://10.0.0.2/
SC=syscalls:sys_enter
EV="$SC"_read,"$SC"_write,"$SC"_poll,"$SC"_ppoll,"$SC"_clock_gettime

echo "== 1: system calls and frames per request (wrk -c50, 12 s)"
taskset -c 1 $BIN/rhttpd --seed 1 -w 14 --stats --tcp $TCP \
  > $OUT/cost-rhttpd.txt 2>&1 &
sleep 0.5
PID=$(pgrep -n -x rhttpd)
taskset -c 0 wrk -t1 -c50 -d12s $URL > $OUT/cost-wrk.txt &
W=$!
sleep 3
sudo perf stat -x, -e "$EV" -p "$PID" -- sleep 5 2> $OUT/cost-perfstat.txt
wait $W; wait
cat $OUT/cost-wrk.txt | grep -E "requests in|Requests/sec"
grep -E "requests|eth_rx|ip_tx|executor" $OUT/cost-rhttpd.txt
awk -F, '{gsub(/syscalls:sys_enter_/, "", $3); printf "%s %s/s\n", $3, $1/5}' \
  $OUT/cost-perfstat.txt
RPS=$(awk '/Requests\/sec/ {print $2}' $OUT/cost-wrk.txt)
awk -F, -v rps="$RPS" '{n += $1} /_read,/ {r = $1} /_write,/ {w = $1}
  END {printf "per request: %.2f read, %.2f write, %.2f in all\n",
    r/5/rps, w/5/rps, n/5/rps}' $OUT/cost-perfstat.txt
awk '/^rhttpd: .* requests/ {req = $4} /eth_rx/ {rx = $2} /ip_tx/ {tx = $2}
  END {printf "frames per request: %.2f in, %.2f out\n", rx/req, tx/req}' \
  $OUT/cost-rhttpd.txt

echo "== 2: perf record -g of rhttpd (5 s of the same load)"
# Kernel addresses are hidden from perf by default (kptr_restrict 1).
KPTR=$(sysctl -n kernel.kptr_restrict)
sudo sysctl -qw kernel.kptr_restrict=0
taskset -c 1 $BIN/rhttpd --seed 1 -w 14 --tcp $TCP > /dev/null 2>&1 &
sleep 0.5
PID=$(pgrep -n -x rhttpd)
taskset -c 0 wrk -t1 -c50 -d12s $URL > /dev/null &
W=$!
sleep 3
sudo perf record -q -g -p "$PID" -o $OUT/cost.perf -- sleep 5 2>/dev/null
wait $W; wait
echo "-- self time by binary"
sudo perf report -i $OUT/cost.perf --stdio --no-children --sort dso \
  2>/dev/null | grep -E "^ +[0-9]"
echo "-- self time, top symbols"
sudo perf report -i $OUT/cost.perf --stdio --no-children --sort dso,sym \
  --percent-limit 1.5 2>/dev/null | grep -E "^ +[0-9]" | head -25
echo "-- time inside (children), the TAP path"
sudo perf report -i $OUT/cost.perf --stdio --children --sort sym 2>/dev/null |
  grep -E "\] (ksys_write|ksys_read|tun_get_user|tun_do_read|\
netif_receive_skb|__netif_receive_skb_core|ip_rcv|tcp_v4_rcv|do_sys_poll|\
rnet::stack::Stack::receive|rnet::stack::Stack::poll)$" | head -12
sudo sysctl -qw kernel.kptr_restrict="$KPTR"

echo "== 3: segments per pipelined answer, rhttpd (tap0) and nginx (vk0)"
sh netns.sh up >/dev/null
seg() { # NAME DEV URL: 1600 requests, 16 at a time, on one connection
  sudo tcpdump --immediate-mode -U -n -s 96 -i $2 -w $OUT/ch13-pipe-$1.pcap \
    "tcp src port 80" 2>/dev/null &
  sleep 1
  h2load --h1 -n 1600 -c 1 -m 16 $3 | grep -E "^(finished|status)"
  sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5
  tcpdump -n -r $OUT/ch13-pipe-$1.pcap 2>/dev/null | grep -v "length 0" |
    awk -v n=$1 '{s++; sub(/.*length /, ""); b += $1}
      END {printf "%s: %d data segments for 1600 responses, %.0f bytes each\n",
        n, s, b/s}'
}
$BIN/rhttpd --seed 1 -w 6 --tcp $TCP > /dev/null 2>&1 &
sleep 0.5
seg rhttpd tap0 http://10.0.0.2/
wait
sudo ip netns exec k13 nginx -c $PWD/nginx.conf
sleep 0.5
seg nginx vk0 http://10.0.1.2/
sudo kill "$(cat /tmp/ch13-nginx.pid)"

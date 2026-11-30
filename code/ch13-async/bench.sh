#!/bin/sh
# Chapter 13's measurements, on one e2-standard-2: every server on CPU 1,
# every load generator on CPU 0 (taskset). rnet's servers are reached
# through tap0 (10.0.0.2); the kernel's through a veth pair into netns
# k13 (10.0.1.2, netns.sh). Rounds interleave the servers, so a slow
# minute on the VM hits all of them.
#   HTTP: rhttpd (rnet), rhttpd-k (the same HTTP code on kernel sockets,
#         a thread per connection), nginx (one worker, epoll);
#         wrk -c1 and -c50 (p50/p99 from --latency), h2load --h1 -c50 -m16.
#   RESP: kvring (rnet) and kvring-k; redis-benchmark -c50, -P1 and -P16.
# Next to each run: CPU 0 and CPU 1 busy (and softirq) from /proc/stat.
# TCP switches for rnet: TCP=k=v,... (passed as --tcp), see below.
# Usage: sh bench.sh [RUNS] [SECS]
set -e
cd "$(dirname "$0")"
RUNS=${1:-3}; SECS=${2:-10}
OUT=out/bench; mkdir -p $OUT
BIN=$PWD/../rnet/target/release
# Nagle off, as nginx has it on keep-alive connections (tcp_nodelay on);
# with it on, pipelined answers wait for the kernel's delayed ACK, 40 ms
# (stall.sh shows it; chapter 9 explains it). Delayed ACK as Linux's.
TCP=${TCP:-nagle=off,delayed_ack=40ms}
TCPOPT="--tcp $TCP"
sh ../lab/tap-up.sh >/dev/null
sh netns.sh up >/dev/null
sudo ip neigh flush dev tap0
C0="taskset -c 0"
# Busy and softirq jiffies of CPU 0 and 1, then the totals.
cpus() { awk '/^cpu[01] / {b = $2+$3+$4+$7+$8; printf "%d %d %d ", b, $8,
  b+$5+$6}' /proc/stat; }
cpu_delta() { echo "$1 $2" | awk '{ for (i = 0; i < 2; i++) {
  b = $(7+3*i) - $(1+3*i); si = $(8+3*i) - $(2+3*i); t = $(9+3*i) - $(3+3*i)
  printf "cpu%d=%.0f%%(si %.0f%%) ", i, 100*b/t, 100*si/t } }'; }

start_http() {
  case $1 in
  rhttpd)
    taskset -c 1 $BIN/rhttpd --seed 1 -w $((SECS + 3)) --stats $TCPOPT \
      > $OUT/$1-$2.txt 2>&1 &
    URL=http://10.0.0.2/ ;;
  rhttpd-k)
    sh netns.sh exec taskset -c 1 $BIN/rhttpd-k 10.0.1.2:80 \
      > $OUT/$1-$2.txt 2>&1 &
    URL=http://10.0.1.2/ ;;
  nginx)
    sudo ip netns exec k13 nginx -c $PWD/nginx.conf
    URL=http://10.0.1.2/ ;;
  esac
  sleep 0.5
}
stop_http() {
  case $1 in
  rhttpd) wait ;;
  rhttpd-k) pkill -x rhttpd-k || true; wait 2>/dev/null || true ;;
  nginx) sudo kill "$(cat /tmp/ch13-nginx.pid)"; sleep 0.5 ;;
  esac
}
start_kv() {
  case $1 in
  kvring)
    taskset -c 1 $BIN/kvring --seed 1 --stats $TCPOPT > $OUT/$1-$2.txt 2>&1 &
    HOST=10.0.0.2 ;;
  kvring-k)
    sh netns.sh exec taskset -c 1 $BIN/kvring-k 10.0.1.2:6379 \
      > $OUT/$1-$2.txt 2>&1 &
    HOST=10.0.1.2 ;;
  esac
  sleep 0.5
}
stop_kv() { redis-cli -h $HOST shutdown >/dev/null 2>&1 || true; wait; }

echo "== $(nproc) CPUs, $(date -u +%FT%TZ), RUNS=$RUNS SECS=$SECS TCP=$TCP"
echo "kernel: $(sysctl -n net.ipv4.tcp_congestion_control)," \
  "tcp_sack $(sysctl -n net.ipv4.tcp_sack)," \
  "tcp_timestamps $(sysctl -n net.ipv4.tcp_timestamps)"
OFF="tcp-segmentation-offload|generic-segmentation-offload|generic-receive"
OFF="$OFF-offload|tx-checksumming|rx-checksumming"
for d in tap0 vk0; do
  echo "$d: $(ethtool -k $d | grep -E "^($OFF):" | tr '\n' ' ')"
done
echo "vk1: $(sudo ip netns exec k13 ethtool -k vk1 | grep -E "^($OFF):" |
  tr '\n' ' ')"
for r in $(seq 1 "$RUNS"); do
  for s in rhttpd rhttpd-k nginx; do
    for c in 1 50; do
      start_http $s c$c-$r
      c0=$(cpus)
      o=$($C0 wrk -t1 -c$c -d${SECS}s --latency $URL)
      cpu=$(cpu_delta "$c0" "$(cpus)")
      stop_http $s
      echo "$o" > $OUT/wrk-$s-c$c-$r.txt
      echo "$o" | awk -v s=$s -v c=$c -v r=$r -v cpu="$cpu" '
        / 50%/ {p50 = $2} / 99%/ {p99 = $2} /Requests\/sec/ {rps = $2}
        /Non-2xx|Socket errors/ {err = err " " $0}
        END {printf "wrk %s c=%s run=%s rps=%s p50=%s p99=%s %s%s\n",
          s, c, r, rps, p50, p99, cpu, err}'
    done
    start_http $s h2-$r
    c0=$(cpus)
    o=$($C0 h2load --h1 -c 50 -m 16 -D $SECS $URL)
    cpu=$(cpu_delta "$c0" "$(cpus)")
    stop_http $s
    echo "$o" > $OUT/h2load-$s-$r.txt
    echo "$o" | awk -v s=$s -v r=$r -v cpu="$cpu" '
      /^finished/ {rps = $4} /^status codes/ {codes = $3 " 2xx, " $9 " 5xx"}
      /^requests:/ {fail = $10}
      END {printf "h2load %s m=16 run=%s rps=%s %s failed=%s %s\n",
        s, r, rps, codes, fail, cpu}'
  done
  for s in kvring kvring-k; do
    for p in 1 16; do
      n=$((p == 1 ? 300000 : 3000000))
      start_kv $s P$p-$r
      c0=$(cpus)
      o=$($C0 redis-benchmark -h $HOST -c 50 -n $n -P $p -t set,get --csv)
      cpu=$(cpu_delta "$c0" "$(cpus)")
      stop_kv
      echo "$o" > $OUT/redis-$s-P$p-$r.txt
      echo "$o" | awk -F, -v s=$s -v p=$p -v r=$r -v cpu="$cpu" '
        /^"SET"|^"GET"/ { gsub(/"/, "");
          printf "redis %s P=%s run=%s %s rps=%s p50=%s p99=%s %s\n",
            s, p, r, $1, $2, $5, $7, cpu }'
    done
  done
done

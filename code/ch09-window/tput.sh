#!/bin/sh
# Chapter 9, a measuring run (e2-standard-2): throughput with and
# without window scaling on a path with a 20 ms round trip (netem, 10 ms
# each way on tap0, queues of 10000 packets so nothing is dropped).
#  1. the kernel sends 20 MB to rnet (rflow serve sink): rnet's receive
#     buffer is 4 MiB and it offers window scale 7, or none;
#  2. rnet sends 20 MB to the kernel (reftool sink): with rnet's option
#     the kernel scales its window (wscale 10), without it the kernel
#     can offer 64 KiB at most. rnet runs without a congestion window
#     (cc=none) so the receiver's window is the only limit.
# RUNS=5 sh tput.sh for five runs of each.
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
REF="python3 ../ref-kernel/reftool.py"
L="sh ../ch08-retransmit/lossy.sh"
RUNS=${RUNS:-3}
N=20000000
sh ../lab/tap-up.sh >/dev/null
sudo ss -K dst 10.0.0.2 > /dev/null 2>&1 || true
$L clear
$L out delay 10ms limit 10000
$L in delay 10ms limit 10000
echo "== netem"
tc qdisc show dev tap0 | grep netem
tc qdisc show dev ifb0 | grep netem
ping -c 3 -q 10.0.0.2 > /dev/null 2>&1 || true
# mbit BYTES SECONDS
mbit() { echo "$1 $2" | awk '{printf "%.1f", $1 * 8 / $2 / 1e6}'; }
# The kernel's retransmissions in the run (nstat since the last call).
krtx() { NSTAT_HISTORY=$OUT/nstat-t nstat -z TcpRetransSegs |
  awk '/TcpRetransSegs/ {print $2}'; }
krtx > /dev/null
# Counters read before and after each run: frames tap0 dropped on the
# way to rnet (its queue was full), packets netem dropped.
tapd() { cat /sys/class/net/tap0/statistics/tx_dropped; }
netd() { (tc -s qdisc show dev tap0; tc -s qdisc show dev ifb0) |
  grep -o "dropped [0-9]*" | awk '{s += $2} END {print s + 0}'; }

echo "== 1: the kernel sends $N bytes to rnet (recv_buf 4 MiB)"
for ws in 7 off; do
  for run in $(seq $RUNS); do
    D0=$(tapd); E0=$(netd)
    $BIN/rflow --info --tcp recv_buf=4194304,window_scale=$ws serve 5010 sink > $OUT/t1-$ws-$run.txt 2>&1 &
    RNET=$!
    sleep 0.3
    $REF connect 10.0.0.2 5010 send $N > /dev/null 2>&1 || true
    wait $RNET || true
    T=$(grep "server: EOF" $OUT/t1-$ws-$run.txt | sed -E 's/.* in ([0-9.]+) s/\1/')
    W=$(grep -o "wscale:[0-9,]*" $OUT/t1-$ws-$run.txt || echo "no wscale")
    echo "window_scale=$ws run $run: $T s, $(mbit $N $T) Mbit/s ($W), kernel retransmitted $(krtx), tap0 dropped $(($(tapd) - D0)), netem dropped $(($(netd) - E0))"
  done
done

echo "== 2: rnet sends $N bytes to the kernel (cc=none)"
for ws in 7 off; do
  for run in $(seq $RUNS); do
    D0=$(tapd); E0=$(netd)
    $REF serve 5011 sink > $OUT/t2-srv.txt 2>&1 &
    SRV=$!
    sleep 0.3
    $BIN/rflow --info --stats --tcp window_scale=$ws,cc=none,send_buf=4194304 connect 10.0.0.1 5011 send $N > $OUT/t2-$ws-$run.txt 2>&1 || true
    wait $SRV || true
    T=$(grep "server: EOF" $OUT/t2-srv.txt | sed -E 's/.* in ([0-9.]+) s/\1/')
    W=$(grep -o "wscale:[0-9,]*" $OUT/t2-$ws-$run.txt || echo "no wscale")
    R=$(grep -o "retrans:[0-9]*" $OUT/t2-$ws-$run.txt | head -1)
    Q=$(awk '/tx_no_room/ {print $2}' $OUT/t2-$ws-$run.txt)
    echo "window_scale=$ws run $run: $T s, $(mbit $N $T) Mbit/s ($W), rnet $R, rnet tx_no_room ${Q:-0}, tap0 dropped $(($(tapd) - D0)), netem dropped $(($(netd) - E0))"
  done
done
$L clear

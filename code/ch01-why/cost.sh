#!/bin/sh
# Chapter 1: what the kernel's stack costs per request. wrk (namespace c,
# pinned to CPU 1) against nginx (one worker, pinned to CPU 0) for 10 s,
# with keep-alive (many requests per connection) and with
# "Connection: close" (one connection per request), 3 runs each; then one
# traced run of each mode (bpftrace and perf stat) to count what one
# request costs in system calls, kernel functions and softirqs.
. "$(dirname "$0")/lab.sh"
up
D=${D:-10}
say nproc; nproc
say "ip netns exec c taskset -c 1 wrk -t1 -c10 -d${D}s [-H \"Connection: close\"] http://$SRV/"
for mode in keepalive close; do
  for r in 1 2 3; do
    cat /proc/stat > $OUT/stat0
    grep -E "NET_RX|NET_TX" /proc/softirqs > $OUT/sirq0
    sh $HERE/wrk.sh $mode $D > $OUT/wrk-$mode-$r.txt
    cat /proc/stat > $OUT/stat1
    grep -E "NET_RX|NET_TX" /proc/softirqs > $OUT/sirq1
    python3 $HERE/costsum.py run $mode $r $OUT/wrk-$mode-$r.txt \
      $OUT/stat0 $OUT/stat1 $OUT/sirq0 $OUT/sirq1 | tee -a $OUT/cost.txt
    echo "  TIME-WAIT sockets on the server side now:" \
      "$(ss -tan state time-wait | tail -n +2 | wc -l)"
    sleep 2
  done
done
say "wrk output of the first run of each mode"
cat $OUT/wrk-keepalive-1.txt $OUT/wrk-close-1.txt

for mode in keepalive close; do
  bpftrace $HERE/count.bt > $OUT/bt-$mode.txt 2>&1 &
  BT=$!
  for i in $(seq 1 60); do
    grep -q ready $OUT/bt-$mode.txt && break
    sleep 1
  done
  perf stat -a -x, -o $OUT/perf-$mode.txt \
    -e raw_syscalls:sys_enter,irq:softirq_entry,net:net_dev_xmit \
    -e net:netif_receive_skb,net:netif_rx,sched:sched_switch \
    -- sh $HERE/wrk.sh $mode 5 > $OUT/wrk-trace-$mode.txt
  kill -INT $BT 2>/dev/null || true
  wait $BT || true
  say "traced run, $mode: bpftrace count.bt and perf stat -a during wrk -d5s"
  grep -E "ERROR|WARNING" $OUT/bt-$mode.txt || true
  python3 $HERE/costsum.py trace $mode $OUT/wrk-trace-$mode.txt \
    $OUT/bt-$mode.txt $OUT/perf-$mode.txt
done
down

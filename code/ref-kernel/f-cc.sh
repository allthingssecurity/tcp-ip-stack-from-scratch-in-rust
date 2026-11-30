#!/bin/sh
# Reference f: throughput of cubic, reno and bbr from a to b through netem
# (20 ms delay on a -> b, with 1% loss and with none), RUNS runs of SECS s.
. "$(dirname "$0")/netns.sh"
modprobe tcp_bbr
RUNS=${RUNS:-3}
SECS=${SECS:-15}
say sysctl net.ipv4.tcp_available_congestion_control
sysctl net.ipv4.tcp_available_congestion_control
say nproc
nproc
rm -f "$OUT/f-results.txt"
for loss in 1 0; do
  ns_up
  if [ $loss = 0 ]; then
    netem_in delay 20ms limit 10000
  else
    netem_in delay 20ms loss 1% limit 10000
  fi
  ip netns exec b iperf3 -s -D -p 5201
  sleep 1
  for cc in cubic reno bbr; do
    for r in $(seq 1 "$RUNS"); do
      j=$OUT/f-$cc-loss$loss-$r.json
      say ip netns exec a iperf3 -c $B -C $cc -t "$SECS" -J \
        "(loss $loss%, run $r)"
      ip netns exec a iperf3 -c $B -p 5201 -C $cc -t "$SECS" -J > "$j"
      python3 "$HERE/iperf-sum.py" one "$j" $cc $loss $r \
        >> "$OUT/f-results.txt"
      tail -n 1 "$OUT/f-results.txt"
    done
  done
  netem_stats
  pkill -f "iperf3 -s -D -p 5201" || true
  ns_down
done
say "summary: Mbit/s received, mean, min and max of $RUNS runs"
python3 "$HERE/iperf-sum.py" table "$OUT/f-results.txt"

#!/bin/sh
# Chapter 15 measurement, client side, UDP: FLOWS copies of chapter 14's
# udpbench (one socket, so one flow, each), WINDOW requests in flight
# each, against recho on rnet's alias; the NIC's hash spreads the flows
# over the server's queues. Prints the sum of their rates and this VM's
# CPU samples.
# Usage: sh udp-load.sh TARGET [SECS] [FLOWS] [WINDOW]
T=${1:?usage: udp-load.sh TARGET [SECS] [FLOWS] [WINDOW]}
SECS=${2:-10}; F=${3:-64}; W=${4:-16}
D=$(cd "$(dirname "$0")" && pwd); mkdir -p "$D/out"
U=$D/../ch14-afxdp/udpbench/target/release/udpbench
for i in $(seq 40); do
  $U ping "$T:7" -d 1 -w 1 2>/dev/null | grep -q " received [1-9]" && break
done
echo "ready after $i"
sh "$D/stat-log.sh" $((SECS + 4)) > "$D/out/stat-client.txt" &
sleep 1
t0=$(date +%s.%N)
for i in $(seq "$F"); do
  $U ping "$T:7" -d "$SECS" -w "$W" > "$D/out/udp-$i.txt" 2>&1 &
done
wait %2 2>/dev/null; sleep 1
while [ "$(pgrep -c -x udpbench)" -gt 0 ]; do sleep 0.5; done
t1=$(date +%s.%N)
echo "== load udp$F start $t0 end $t1 ($F flows, window $W)"
cat "$D"/out/udp-*.txt | awk '/req\/s/ {s += $2; n++}
  / lost / {lost += $(NF-2)}
  END {printf "Requests/sec: %.0f (sum of %d flows), lost %d\n", s, n, lost}'
wait
echo "== client /proc/stat samples"
cat "$D/out/stat-client.txt"

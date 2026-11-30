#!/bin/sh
# Chapter 15 measurement, client side: wrk against one server
# (bench-server.sh on the other VM), with this VM's CPUs sampled too, so
# that every run shows whether the client had CPU to spare. The load
# prints its window in Unix time for summarize.py.
# Usage: sh bench-http.sh URL [SECS] [CONNECTIONS] [THREADS]
U=${1:?usage: bench-http.sh URL [SECS] [CONNECTIONS] [THREADS]}
SECS=${2:-10}; C=${3:-400}; T=${4:-$(nproc)}
D=$(dirname "$0"); mkdir -p "$D/out"
ulimit -n 65536 2>/dev/null
for i in $(seq 40); do
  curl -s -m 1 -o /dev/null "$U/" && break
  sleep 1
done
echo "ready after $i"
sh "$D/stat-log.sh" $((SECS + 4)) > "$D/out/stat-client.txt" &
sleep 1
t0=$(date +%s.%N)
o=$(wrk -t"$T" -c"$C" -d"${SECS}s" --latency "$U/")
t1=$(date +%s.%N)
echo "== load c$C start $t0 end $t1 (wrk -t$T -c$C)"
K="Latency|Req/Sec|^ +(50|90|99)%|requests in|Requests/sec|Transfer/sec"
echo "$o" | grep -E "$K|Socket errors|Non-2xx"
wait
echo "== client /proc/stat samples"
cat "$D/out/stat-client.txt"

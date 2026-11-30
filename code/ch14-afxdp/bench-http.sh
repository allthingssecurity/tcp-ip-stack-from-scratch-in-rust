#!/bin/sh
# Chapter 14 HTTP measurement, client side: three wrk loads against one
# server (bench-server.sh on the other VM), each 10 s, with this VM's
# CPUs sampled too. Each load prints its window in Unix time, so that
# summarize.py can take the server's CPU samples from inside it.
#   c1      one connection, the 13-byte page: latency
#   c50     50 connections, the 13-byte page: requests/s, CPU/request
#   c50-16k 50 connections, the 16 KiB page: full-size frames
# Usage: sh bench-http.sh URL [SECS]
U=${1:?usage: bench-http.sh URL [SECS]}; SECS=${2:-10}
D=$(dirname "$0"); mkdir -p "$D/out"
for i in $(seq 40); do
  curl -s -m 1 -o /dev/null "$U/" && break
  sleep 1
done
echo "ready after $i"
sh "$D/stat-log.sh" $((3 * (SECS + 2) + 2)) > "$D/out/stat-client.txt" &
for load in c1 c50 c50-16k; do
  case $load in
  c1) a="-t1 -c1"; p=/ ;;
  c50) a="-t2 -c50"; p=/ ;;
  c50-16k) a="-t2 -c50"; p=/16k ;;
  esac
  sleep 1
  t0=$(date +%s.%N)
  o=$(wrk $a -d${SECS}s --latency "$U$p")
  t1=$(date +%s.%N)
  echo "== load $load start $t0 end $t1"
  K="Latency|Req/Sec|^ +(50|90|99)%|requests in|Requests/sec|Transfer/sec"
  echo "$o" | grep -E "$K|Socket errors|Non-2xx"
done
wait
echo "== client /proc/stat samples"
cat "$D/out/stat-client.txt"

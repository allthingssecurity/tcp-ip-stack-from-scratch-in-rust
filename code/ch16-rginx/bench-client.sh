#!/bin/sh
# Chapter 16 benchmark, client side: the loads, one after the other,
# against one server (bench-server.sh), with this machine's CPUs sampled
# too, so that a saturated client shows (chapter 14 found its client was
# the limit). Each load prints its window in Unix time for summarize.py,
# and the server's own request count from its status page (nginx's
# stub_status, rginx's copy of it), because a client can miscount
# (warstories-ch13.md, story 2).
#   c1        wrk, 1 connection, small.txt (13 B): latency, nothing queued
#   small     wrk, CONNS connections, small.txt: requests/s
#   16k, 1m   wrk, CONNS connections, 16k.bin / 1m.bin: large files
#   churn     wrk, CONNS/5 connections, "Connection: close": connections/s
#   pipe      h2load, CONNS connections x 16 pipelined, small.txt
#   rate1m=R  wrk2, 50 connections at R requests/s, 1m.bin (large files
#             at a rate below the VMs' network caps)
#   rate=R    wrk2, CONNS connections at R requests/s, small.txt: p50,
#             p99, p999 measured from when each request was due
#   kv        wrk, CONNS connections, /kv/k1 (rginx only: proxied)
# Environment: THREADS (wrk threads: the client's vCPUs, 2), CONNS (50),
#   STATUS (/rginx_status or /nginx_status: picked from the URL's port).
# Usage: sh bench-client.sh URL SECS LOAD...
U=${1:?usage: bench-client.sh URL SECS LOAD...}; SECS=${2:-10}; shift 2
D=$(cd "$(dirname "$0")" && pwd); mkdir -p "$D/out"
T=${THREADS:-2}; C=${CONNS:-50}
WRK2=${WRK2:-$HOME/bin/wrk2}
case $U in
*:8080*|*10.0.1.2*) STATUS=${STATUS:-/nginx_status} ;;
*) STATUS=${STATUS:-/rginx_status} ;;
esac
for i in $(seq 40); do
  curl -s -m 1 -o /dev/null "$U/small.txt" && break
  sleep 1
done
echo "ready after $i; $U, $T threads, $C connections, $SECS s per load"
served() { curl -s -m 2 "$U$STATUS" | sed -n 3p | awk '{print $3}'; }
RATES=$(echo "$@" | tr ' ' '\n' | grep -c "^rate" || true)
sh "$D/stat-log.sh" $(($# * (SECS + 4) + RATES * (${RSECS:-30} - SECS) + 8)) \
  > "$D/out/stat-client.txt" &
L="$D/report.lua"
for load in "$@"; do
  sleep 1
  s0=$(served)
  t0=$(date +%s.%N)
  case $load in
  c1) o=$(wrk -t1 -c1 -d"${SECS}s" -s "$L" "$U/small.txt") ;;
  small) o=$(wrk -t"$T" -c"$C" -d"${SECS}s" -s "$L" "$U/small.txt") ;;
  16k) o=$(wrk -t"$T" -c"$C" -d"${SECS}s" -s "$L" "$U/16k.bin") ;;
  1m) o=$(wrk -t"$T" -c"$C" -d"${SECS}s" -s "$L" "$U/1m.bin") ;;
  churn)
    o=$(wrk -t"$T" -c$((C / 5)) -d"${SECS}s" -s "$L" \
      -H "Connection: close" "$U/small.txt") ;;
  pipe)
    o=$(h2load --h1 -t "$T" -c "$C" -m 16 -D "$SECS" "$U/small.txt" |
      grep -E "^(finished|requests|status|time for request)") ;;
  rate=*)
    # wrk2 spends its first 10 s calibrating: a rate load runs RSECS.
    o=$("$WRK2" -t"$T" -c"$C" -d"${RSECS:-30}s" -R"${load#rate=}" \
      -s "$L" "$U/small.txt") ;;
  rate1m=*)
    o=$("$WRK2" -t"$T" -c50 -d"${RSECS:-30}s" -R"${load#rate1m=}" \
      -s "$L" "$U/1m.bin") ;;
  kv) o=$(wrk -t"$T" -c"$C" -d"${SECS}s" -s "$L" "$U/kv/k1") ;;
  *) echo "unknown load $load"; continue ;;
  esac
  t1=$(date +%s.%N)
  s1=$(served)
  echo "== load $load start $t0 end $t1"
  K="^== result|requests in|Requests/sec|Socket errors|Non-2xx"
  echo "$o" | grep -E "$K|^(finished|requests|time for)"
  echo "server requests $((${s1:-0} - ${s0:-0})) (status page: $s0 -> $s1)"
done
wait
echo "== client /proc/stat samples"
cat "$D/out/stat-client.txt"

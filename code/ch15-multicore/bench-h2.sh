#!/bin/sh
# Chapter 15 measurement, client side, pipelined: h2load in HTTP/1.1
# mode with DEPTH requests in flight per connection (chapter 13's -m 16),
# against one server, with this VM's CPUs sampled. A pipelined request
# costs the client far less than wrk's one-at-a-time ones, so the client
# keeps up with more server cores.
# Usage: sh bench-h2.sh URL [SECS] [CONNECTIONS] [DEPTH] [THREADS]
U=${1:?usage: bench-h2.sh URL [SECS] [CONNECTIONS] [DEPTH] [THREADS]}
SECS=${2:-10}; C=${3:-400}; M=${4:-16}; T=${5:-$(nproc)}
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
o=$(h2load --h1 -t "$T" -c "$C" -m "$M" -D "$SECS" "$U/" 2>&1)
t1=$(date +%s.%N)
echo "== load h2-c$C-m$M start $t0 end $t1 (h2load --h1 -t$T -c$C -m$M -D$SECS)"
echo "$o" | grep -E "^finished|^requests:|^status codes:|^traffic:"
# h2load's req/s counts every response; the succeeded count is the one
# to trust (chapter 13, war story 2), over the measured seconds.
echo "$o" | awk -v s="$SECS" '/^finished in/ {gsub(/s,/, "", $3); t = $3}
  /^requests:/ {ok = $8}
  END {if (t > 0) printf "Requests/sec: %.0f (succeeded %d in %s s)\n", ok / t, ok, t}'
wait
echo "== client /proc/stat samples"
cat "$D/out/stat-client.txt"

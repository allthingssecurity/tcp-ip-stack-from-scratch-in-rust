#!/bin/sh
# Chapter 16, on the client: 200 responses of 1 MiB a second (1.7 Gbit/s)
# against one server, from one wrk2 thread and from sixteen. With one
# thread the requests rarely overlap; with sixteen, threads that start
# together send at the same moments, and several megabytes leave at once:
# the latency then shows how fast the server moves bytes, not how fast it
# answers one request. Plus single transfers with curl.
# Usage: sh rate1m.sh URL
U=${1:?usage: rate1m.sh URL}
for i in 1 2 3; do
  curl -s -o /dev/null -w "curl, kept connection: %{time_total} s\n" \
    "$U/1m.bin" -o /dev/null "$U/1m.bin" | tail -1
done
for a in "-t1 -c50" "-t16 -c16" "-t16 -c50"; do
  echo "-- wrk2 $a -R200 -d30s"
  ~/bin/wrk2 $a -R200 -d30s -s report.lua "$U/1m.bin" | grep "== result"
done

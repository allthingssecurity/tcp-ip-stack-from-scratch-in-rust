#!/bin/sh
# What a request costs rhttpd on tap0 with two builds of rnet, side by
# side: wrk -c50 and -c400 (one request at a time on each connection)
# against rhttpd on CPU 1, wrk on CPU 0, chapter 13's switches. For each
# run: requests/s and the busy time of both CPUs per request (the whole
# VM, wrk included). Then each build once more under cachegrind, which
# counts the instructions rhttpd executes per request it serves (a
# cachegrind run is some 30 times slower, so the load is lighter; the
# count does not depend on the speed). Needs valgrind for that part.
# Usage: sh sched-tap.sh ROUNDS DIR...   (DIR: an rnet/target/release)
set -e
cd "$(dirname "$0")"
ROUNDS=${1:?usage: sched-tap.sh ROUNDS DIR...}; shift
OUT=out; mkdir -p $OUT
TCP="--tcp nagle=off,delayed_ack=40ms"
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
cpus() { awk '/^cpu / {print $2+$3+$4+$7+$8}' /proc/stat; }
for r in $(seq "$ROUNDS"); do
  for c in 50 400; do
    for d in "$@"; do
      taskset -c 1 "$d/rhttpd" --seed 1 -w 13 --stats $TCP \
        > $OUT/sched-tap.txt 2>&1 &
      sleep 0.5
      a=$(cpus)
      o=$(taskset -c 0 wrk -t1 -c$c -d10s http://10.0.0.2/)
      b=$(cpus)
      wait
      rps=$(echo "$o" | awk '/Requests\/sec/ {print $2}')
      n=$(echo "$o" | awk '/requests in/ {print $1}')
      echo "$a $b $n" | awk -v d="$d" -v c=$c -v r=$r -v rps="$rps" '{
        hz = 100; busy = ($2 - $1) / hz
        printf "round %d c%d %s: %s requests/s, ", r, c, d, rps
        printf "%.2f us of CPU per request\n", 1e6 * busy / $3 }'
    done
  done
done
command -v valgrind >/dev/null || exit 0
for d in "$@"; do
  taskset -c 1 valgrind -q --tool=cachegrind --cache-sim=no \
    --cachegrind-out-file=$OUT/cg.out "$d/rhttpd" --seed 1 \
    -w 25 --stats $TCP > $OUT/sched-tap-cg.txt 2>&1 &
  sleep 5
  taskset -c 0 wrk -t1 -c50 -d10s http://10.0.0.2/ > /dev/null
  wait
  n=$(sed -n 's/^rhttpd: .* \([0-9]*\) requests$/\1/p' $OUT/sched-tap-cg.txt)
  cg_annotate $OUT/cg.out 2>/dev/null | grep "PROGRAM TOTALS" |
    awk -v d="$d" -v n="$n" '{gsub(",", "", $1)
      printf "cachegrind %s: %d requests, %d instructions per request\n",
        d, n, $1 / n}'
done

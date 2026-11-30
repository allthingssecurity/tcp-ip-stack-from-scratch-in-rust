#!/bin/sh
# What rnet's scheduling costs per request, counted, not timed:
# tests/sched.rs runs closed loops of requests between two stacks in
# virtual time (1, 50 and 400 connections, 20,000 requests each, after
# every connection is up) and prints the server's tcp_schedule calls and
# index operations per request. Then each loop runs again under
# cachegrind, which counts the instructions executed (both stacks, the
# simulated wire and the test's application) and the share of the
# functions that schedule; both are divided by all the requests served.
# Needs valgrind (sudo apt install valgrind).
# Usage: sh sched-cost.sh [RNET-DIR]
set -e
R=${1:-$(dirname "$0")/../rnet}
cd "$R"
cargo test -q --release --test sched -- --nocapture --test-threads=1 2>&1 |
  grep -E "connections:|test result"
BIN=$(ls -t target/release/deps/sched-* | grep -v '\.d$' | head -1)
OUT=$(mktemp)
echo "== instructions per request (cachegrind)"
for t in one_connection fifty_connections four_hundred_connections; do
  n=$(valgrind -q --tool=cachegrind --cache-sim=no \
    --cachegrind-out-file="$OUT" "$BIN" --exact "$t" --nocapture 2>&1 |
    sed -n 's/.*requests in all \([0-9]*\).*/\1/p')
  cg_annotate --show-percs=no "$OUT" 2>/dev/null | awk -v t="$t" -v n="$n" '
    /PROGRAM TOTALS/ { gsub(",", "", $1); all = $1 }
    /^> / { v = $2; gsub(",", "", v)
      if ($0 ~ /Stack>::tcp_(schedule|poll)[:<]/ || $0 ~ /btree/) s += v }
    END { printf "%s: %d requests, %d instructions each, %d of them", t, n,
      all / n, s / n; print " in tcp_schedule, tcp_poll and BTree code" }'
done
rm -f "$OUT"

#!/bin/sh
# Chapter 15 changed rnet's driver batch (RX_BATCH 256, chapter 13's patch),
# the --stats printing and the connect path: rerun the scripts of earlier
# chapters that use them (on a writing VM with tap0), each to its own log,
# and print the lines that show they still work.
cd "$(dirname "$0")"
mkdir -p out
(cd ../rnet && cargo build -q --release)
(cd ../ch05-udp && sh run.sh > ../ch15-multicore/out/rerun-ch05.txt 2>&1)
echo "== chapter 5 (exit $?)"
grep -E "^==|recho|unreachable|bytes" out/rerun-ch05.txt | head -20
(cd ../ch13-async && sh run.sh > ../ch15-multicore/out/rerun-ch13.txt 2>&1)
echo "== chapter 13 (exit $?)"
grep -E "^==|HTTP/1.1 200|f52a|succeeded|Requests/sec|rhttpd:|PONG|ERR|executor" \
  out/rerun-ch13.txt | head -40

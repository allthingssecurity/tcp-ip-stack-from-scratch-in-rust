#!/bin/sh
# Chapter 18: long seeded runs (rsim), on rnet as the simulator found it
# (a scratch copy with before/ch18-five-bugs.patch, which puts the five
# bugs of warstories-ch18.md back) and on today's rnet, which has the
# fixes (lead/*.patch, applied 2026-11-30).
#  1. the chapter's fast tests (cargo test, tests/ch18_*.rs);
#  2. rnet with the five bugs: seeds 1..2000 with everything drawn from
#     the seed, then the same seeds with the server waiting for the
#     client's FIN; failures grouped by kind; seed 6 and seed 17 replayed;
#  3. today's rnet: seeds 1..20000, both ways, and the ignored tests.
# Usage: sh sim.sh [1 2 3]
set -u
cd "$(dirname "$0")"
HERE=$(pwd)
R=$HOME/code/rnet
PARTS=${*:-1 2 3}
kinds() {
  grep -E "^seed [0-9]+: (FAIL|PANIC)|breaks:" "$1" |
    sed -E "s/^seed [0-9]+: FAIL (t=[0-9.]+: )?//; s/[0-9]+/N/g" |
    cut -c1-58 | sort | uniq -c | sort -rn
}
for part in $PARTS; do case $part in
1)
  echo "== 1: cargo test --release --test ch18_sim --test ch18_scripts"
  (cd $R && cargo test -q --release --test ch18_sim --test ch18_scripts \
    2>&1 | grep -E "^test result|ignored|FAILED|panicked" | grep -v "^$")
  ;;
2)
  echo "== 2: rnet with the five bugs (before/ch18-five-bugs.patch)"
  sh scratch.sh ch18-bugs before/ch18-five-bugs.patch
  B=$HOME/ch18-scratch/ch18-bugs
  for w in "" --server-waits; do
    echo "-- rsim --seeds 1..2000 -q $w"
    /usr/bin/time -q -f "%e s, %M KB" $B/target/release/rsim --seeds 1..2000 \
      -q $w > /tmp/ch18-rsim.txt 2> /tmp/ch18-time.txt
    tail -1 /tmp/ch18-rsim.txt | sed -E "s/\[([0-9]+, ){12}[^]]*\]/[...]/"
    echo "  (real time $(cat /tmp/ch18-time.txt))"
    kinds /tmp/ch18-rsim.txt
  done
  echo "-- rsim --seed 6 (the first lines and the last frames)"
  $B/target/release/rsim --seed 6 | head -9 | cut -c1-200
  echo "-- rsim --seed 17 --server-waits"
  $B/target/release/rsim --seed 17 --server-waits | head -9 | cut -c1-200
  ;;
3)
  echo "== 3: today's rnet (with lead/*.patch)"
  for p in lead/*.patch; do echo "   $(basename $p)"; done
  S=$R
  for w in "" --server-waits; do
    echo "-- rsim --seeds 1..20000 -q $w"
    /usr/bin/time -q -f "%e s, %M KB" $S/target/release/rsim --seeds 1..20000 \
      -q $w > /tmp/ch18-rsim.txt 2> /tmp/ch18-time.txt
    tail -1 /tmp/ch18-rsim.txt | sed -E "s/\[([0-9]+, ){12}[^]]*\]/[...]/"
    echo "  (real time $(cat /tmp/ch18-time.txt))"
    kinds /tmp/ch18-rsim.txt
  done
  echo "-- the ignored tests"
  (cd $S && cargo test -q --release --test ch18_sim --test ch18_scripts \
    -- --include-ignored 2>&1 | grep -E "^test result|FAILED|panicked")
  ;;
esac; done

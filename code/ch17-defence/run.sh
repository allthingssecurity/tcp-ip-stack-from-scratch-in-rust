#!/bin/sh
# Chapter 17: the defence half's measurements, on e2-standard-2 (tcp2).
#   1. the TCP fixes: unit tests from the fuzzers' shrunk inputs
#   2. SYN floods: rnet and Linux, cookies off and on, 3 runs each
# Usage: ./run.sh [1 2]...   (all by default)
set -e
cd "$(dirname "$0")"
PARTS=${*:-1 2}
for p in $PARTS; do
  case $p in
  1)
    echo "== 1. unit and loopback tests of chapter 17"
    T="size_of.*bytes|cookies (on|off): .*|panicked.*|test result: .*"
    (cd ../rnet && cargo build -q --release &&
      cargo test -q --release --lib -- tcp::sack tcp::segment tcp::cookie \
        tcp::send 2>&1 | grep -E "^test result|panicked" &&
      cargo test --release --test ch17_defence -- --nocapture \
        --test-threads=1 2>&1 |
        grep -oE "$T")
    ;;
  2)
    echo "== 2. SYN floods (backlog 16, flood for 30 s, 8 connects)"
    for t in rnet linux; do
      sudo sh flood.sh $t off none $t-base
      for r in 1 2 3; do
        sudo sh flood.sh $t off u1000 $t-off-$r
        sudo sh flood.sh $t on u1000 $t-on-$r
        sudo sh flood.sh $t on flood $t-max-$r
      done
    done
    ;;
  esac
done

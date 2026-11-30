#!/bin/sh
# Chapter 18: war stories of earlier chapters, reproduced against the code
# before their fix. Each before/chNN-*.patch puts one old bug back into a
# scratch copy of today's rnet (which has the lead/ patches, so that only
# that bug differs); the same check then runs on the copy with and
# without it.
#  ch06-data-before-accept  (warstories-ch06.md 5): rsim, seeds 1..300
#  ch11-tx-queue-full       (warstories-ch09.md 3, -ch11.md 2): the test
#                           a_tap_sized_queue_loses_nothing_on_a_clean_wire
#                           and rsim --faults none, seeds 1..300
#  ch11-stretch-ack         (warstories-ch11.md 1): rdrill stretch-ack.pkt
# Usage: sh before.sh
set -u
cd "$(dirname "$0")"
R=$HOME/code/rnet
SC=$HOME/ch18-scratch
sh scratch.sh lead
for b in ch06-data-before-accept ch11-tx-queue-full ch11-stretch-ack; do
  sh scratch.sh $b before/$b.patch
done
sum() { tail -1 | sed -E "s/\[([0-9]+, ){8}[^]]*\]/[...]/; s/; [0-9]+ s of virtual.*//"; }
first() { grep -m1 -A1 -E "^seed [0-9]+: FAIL" | cut -c1-160; }

echo "== ch06: data that arrived before accept (rsim --seeds 1..300 -q)"
for v in lead ch06-data-before-accept; do
  echo "-- $v"
  $SC/$v/target/release/rsim --seeds 1..300 -q > /tmp/ch18-b.txt
  sum < /tmp/ch18-b.txt
  first < /tmp/ch18-b.txt
done

echo "== ch09/ch11: a burst larger than the 256-frame transmit queue"
for v in lead ch11-tx-queue-full; do
  echo "-- $v: cargo test a_tap_sized_queue_loses_nothing_on_a_clean_wire"
  (cd $SC/$v && cargo test -q --release --test ch18_sim a_tap_sized \
    2>&1 | grep -E "^test result|panicked|retransmissions" | cut -c1-160)
  echo "-- $v: rsim --seeds 1..300 --faults none -q"
  $SC/$v/target/release/rsim --seeds 1..300 --faults none -q > /tmp/ch18-b.txt
  sum < /tmp/ch18-b.txt
  first < /tmp/ch18-b.txt
done

echo "== ch11: slow start against a stretch ACK (rdrill stretch-ack.pkt)"
for v in lead ch11-stretch-ack; do
  echo "-- $v"
  $SC/$v/target/release/rdrill $R/tests/scripts/stretch-ack.pkt |
    grep -E "^ +1[3-5] |segments|PASS|FAIL" | tail -6
done

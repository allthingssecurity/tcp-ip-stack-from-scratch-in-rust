#!/bin/sh
# Chapter 17: the TCP fixes (tcp/sack.rs, tcp/send.rs, tcp/segment.rs).
# Builds the fuzz workspace on today's rnet, replays the shrunk inputs
# (crashes/*.min) and every crashing input the campaign saved, then
# fuzzes again for SECS seconds: the generator and rfuzz on the stack
# target side by side (one vCPU each), then libFuzzer on it, then rfuzz
# on the TCP parser for 60 s.
# Usage: verify-tcp.sh CAMPAIGN_OUT SECS
set -u
cd "$(dirname "$0")"
OUT=$1; SECS=$2
F=$HOME/code/rnet/fuzz
RF=$F/target/inline/release/rfuzz
LF=$F/libfuzzer/target/release/rnet-libfuzzer
(cd $F && NOCHECK=1 sh build.sh inline >/dev/null &&
  sh libfuzzer/build.sh >/dev/null)
echo "-- replay: the shrunk inputs"
for f in crashes/*.min; do
  t=$(basename "$f" | cut -d- -f1)
  printf "%s: " "$(basename "$f")"
  $RF run "$t" "$f" | tail -1
done
echo "-- replay: every input the campaign saved, by its first signature"
for f in $(ls -d "$OUT"/lane*/*/[abc]*/crashes/* 2>/dev/null | grep -v txt); do
  t=$(basename "$f" | cut -d- -f1)
  printf "%s %s: " "$(head -1 "$f.txt")" "$t"
  $RF run "$t" "$f" | tail -1
done | sort | uniq -c
echo "-- generator (CPU 0) and rfuzz (CPU 1), stack, $SECS s"
rm -rf /tmp/vt; mkdir -p /tmp/vt/corpus /tmp/vt/lcorpus
$RF seeds stack /tmp/vt/seeds --n 16 --seed 100
taskset -c 0 $RF gen stack --secs "$SECS" --seed 11 \
  --crashes /tmp/vt/gcrashes > /tmp/vt/gen.txt 2>&1 &
taskset -c 1 $RF fuzz stack --secs "$SECS" --seed 11 --corpus /tmp/vt/corpus \
  --crashes /tmp/vt/fcrashes /tmp/vt/seeds > /tmp/vt/fuzz.txt 2>&1
wait
grep -E "^RESULT|^  " /tmp/vt/gen.txt /tmp/vt/fuzz.txt | sed "s|/tmp/vt/||"
echo "-- libFuzzer, stack, $SECS s"
RNET_TARGET=stack RNET_CRASHES=/tmp/vt/lcrashes taskset -c 0 $LF \
  -max_total_time="$SECS" -max_len=8192 -seed=11 -timeout=10 \
  /tmp/vt/lcorpus /tmp/vt/seeds 2>&1 | grep -E "NEW BUG|DONE"
echo "-- rfuzz, tcp parser, 60 s"
$RF seeds tcp /tmp/vt/tseeds --n 16 --seed 100
taskset -c 0 $RF fuzz tcp --secs 60 --seed 11 --corpus /tmp/vt/tcorpus \
  --crashes /tmp/vt/tcrashes /tmp/vt/tseeds | grep -E "^RESULT|^  |NEW BUG"
echo "-- soak, 2 million frames, normal and hostile"
$RF soak --n 2000000 --seed 3 --crashes /tmp/vt/soak | grep -E "^RESULT|^  "
$RF soak --n 2000000 --seed 3 --hostile --crashes /tmp/vt/soak |
  grep -E "^RESULT|^  "

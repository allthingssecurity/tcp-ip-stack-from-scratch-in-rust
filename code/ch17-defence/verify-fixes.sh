#!/bin/sh
# Chapter 17: after the fixes. Builds the fuzz workspace on today's rnet
# (with the icmp.rs and arp.rs fixes), replays every crashing input the
# campaign saved, then fuzzes the stack target again: the generator and
# libFuzzer, SECS seconds each. Then the same on a scratch copy with the
# proposed stack.rs patch (lead/time-exceeded-broadcast.patch) applied.
# Usage: verify-fixes.sh CAMPAIGN_OUT SECS
set -u
cd "$(dirname "$0")"
OUT=$1; SECS=$2
F=$HOME/code/rnet/fuzz
fuzz() {  # $1: fuzz workspace
  RF=$1/target/inline/release/rfuzz
  LF=$1/libfuzzer/target/release/rnet-libfuzzer
  echo "-- replay: the first input of every signature the campaign saved"
  for f in $(ls -d "$OUT"/lane*/*/[abc]*/crashes/* 2>/dev/null | grep -v txt); do
    t=$(basename "$f" | cut -d- -f1)
    printf "%s %s: " "$(head -1 "$f.txt")" "$t"
    $RF run "$t" "$f" | tail -1
  done | sort | uniq -c
  echo "-- generator, stack, $SECS s"
  taskset -c 0 $RF gen stack --secs "$SECS" --seed 11 | grep -E "^RESULT|^  "
  echo "-- libFuzzer, stack, $SECS s"
  rm -rf /tmp/vf; mkdir -p /tmp/vf/corpus
  $RF seeds stack /tmp/vf/seeds --n 16 --seed 100
  RNET_TARGET=stack RNET_CRASHES=/tmp/vf/crashes taskset -c 0 $LF \
    -max_total_time="$SECS" -max_len=8192 -seed=11 -timeout=10 \
    /tmp/vf/corpus /tmp/vf/seeds 2>&1 | grep -E "NEW BUG|DONE"
}
echo "== rnet with the icmp.rs and arp.rs fixes"
(cd $F && NOCHECK=1 sh build.sh inline >/dev/null && sh libfuzzer/build.sh >/dev/null)
fuzz $F
echo "== and with lead/time-exceeded-broadcast.patch (scratch copy)"
S=$HOME/ch17-patched
rm -rf "$S"; mkdir -p "$S"; cp -r $HOME/code/rnet "$S/rnet"
rm -rf "$S/rnet/target" "$S/rnet/fuzz/target" "$S/rnet/fuzz/libfuzzer/target"
P=$PWD/lead/time-exceeded-broadcast.patch
(cd "$S/rnet" && patch -p1 < "$P")
(cd "$S/rnet/fuzz" && NOCHECK=1 sh build.sh inline >/dev/null &&
  sh libfuzzer/build.sh >/dev/null)
fuzz "$S/rnet/fuzz"

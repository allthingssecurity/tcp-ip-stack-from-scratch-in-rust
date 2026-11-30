#!/bin/sh
# Chapter 17: the proposed stack.rs patch (lead/time-exceeded-broadcast.patch)
# on a scratch copy of today's rnet: replay the campaign's Time Exceeded
# inputs, then the generator on the stack target for SECS seconds.
# Usage: verify-patch.sh CAMPAIGN_OUT SECS
set -u
cd "$(dirname "$0")"
OUT=$1; SECS=$2
P=$PWD/lead/time-exceeded-broadcast.patch
S=$HOME/ch17-patched
rm -rf "$S"; mkdir -p "$S"; cp -r $HOME/code/rnet "$S/rnet"
rm -rf "$S/rnet/target" "$S/rnet/fuzz/target" "$S/rnet/fuzz/libfuzzer/target"
(cd "$S/rnet" && patch -p1 < "$P")
(cd "$S/rnet/fuzz" && NOCHECK=1 sh build.sh inline >/dev/null)
RF=$S/rnet/fuzz/target/inline/release/rfuzz
echo "-- replay: every saved input whose signature was the Time Exceeded check"
for f in $(grep -l "ICMP 11/1" "$OUT"/lane*/stack/[abc]*/crashes/*.txt); do
  $RF run stack "${f%.txt}" | tail -1
done | sort | uniq -c
echo "-- generator, stack, $SECS s"
taskset -c 0 $RF gen stack --secs "$SECS" --seed 11 | grep -E "^RESULT|^  "
echo "-- check.sh on the patched copy (fmt, clippy, tests, build)"
(cd "$S/rnet" && ./check.sh 2>&1 | tail -4; echo "check.sh exit $?")

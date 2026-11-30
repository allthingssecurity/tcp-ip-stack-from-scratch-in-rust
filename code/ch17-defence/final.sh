#!/bin/sh
# Chapter 17: the last checks, into out/after/:
#   verify-patch  the stack.rs patch in lead/ on a scratch copy (check.sh too)
#   fuzz-build    the fuzz workspace: cargo fmt, three builds, clippy, tests
#   corpus-sizes  input lengths in run 1's corpora (libFuzzer and rfuzz)
cd "$(dirname "$0")"
A=out/after
sh verify-patch.sh out 300 > $A/verify-patch.txt 2>&1
(cd ../rnet/fuzz && cargo fmt --all && (cd libfuzzer && cargo fmt) &&
  sh build.sh inline plain guard && sh libfuzzer/build.sh) \
  > $A/fuzz-build.txt 2>&1
echo "build exit $?" >> $A/fuzz-build.txt
for t in lane0/icmp lane0/udp lane1/frag lane2/stack; do
  for r in a1 b1; do
    printf "%s %s: " $t $r
    ls -l out/$t/$r/corpus | awk 'NR > 1 {n++; s += $5; if ($5 > m) m = $5}
      END {printf "%d files, mean %.0f bytes, max %d\n", n, s / n, m}'
  done
done > $A/corpus-sizes.txt
grep -o "lim: [0-9]*" out/lane0/icmp/a1.log | sed -n "1p;\$p" >> $A/corpus-sizes.txt

#!/bin/sh
# Chapter 17: fuzz every rnet parser and the whole Stack::receive.
# Runs on the e2-micro with Ubuntu's rustc: rfuzz needs no nightly, no
# RUSTC_BOOTSTRAP and no crate beyond rnet's libc.
#
#   sh fuzz.sh                 every target: 60 s per parser, 300 s for
#                              frag and for stack (about 17 minutes)
#   sh fuzz.sh stack 600       one target, your budget in seconds
#   ROUTE=libfuzzer sh fuzz.sh the same targets under libFuzzer (needs
#                              crates.io for libfuzzer-sys, and g++)
#
# Inputs that crash land in out/crashes/TARGET-*, with a .txt that names
# the panic. Replay one, frame by frame:
#   ../rnet/fuzz/target/inline/release/rfuzz run stack out/crashes/stack-...
set -e
cd "$(dirname "$0")"
F=../rnet/fuzz
OUT=out
mkdir -p $OUT/crashes
ROUTE=${ROUTE:-rfuzz}
if [ "$ROUTE" = libfuzzer ]; then
  sh $F/libfuzzer/build.sh
fi
NOCHECK=1 sh $F/build.sh inline
RF=$F/target/inline/release/rfuzz
LF=$F/libfuzzer/target/release/rnet-libfuzzer
if [ $# -gt 0 ]; then
  TARGETS=$1
else
  TARGETS="eth arp ipv4 icmp udp tcp trace frag stack"
fi
for t in $TARGETS; do
  case $t in frag | stack) secs=${2:-300} ;; *) secs=${2:-60} ;; esac
  # Seed inputs from the structure-aware generator: valid frames, so the
  # fuzzer starts past the checks a random byte string fails.
  $RF seeds "$t" $OUT/seeds-$t --n 16 --seed 100
  echo "== $t, $secs s"
  if [ "$ROUTE" = libfuzzer ]; then
    case $t in frag | stack) len=8192 ;; *) len=1600 ;; esac
    mkdir -p $OUT/corpus-$t
    RNET_TARGET=$t RNET_CRASHES=$OUT/crashes $LF -max_total_time="$secs" \
      -max_len=$len -timeout=10 $OUT/corpus-$t $OUT/seeds-$t 2>&1 |
      grep -E "NEW BUG|DONE"
  else
    $RF fuzz "$t" --secs "$secs" --corpus $OUT/corpus-$t \
      --crashes $OUT/crashes $OUT/seeds-$t | grep -v "^#"
  fi
done

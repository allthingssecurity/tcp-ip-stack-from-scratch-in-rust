#!/bin/sh
# Chapter 17: one input per bug the campaign found, shrunk with
# `rfuzz min` and replayed with `rfuzz run` (for the stack target every
# frame in and out is printed), on the campaign's own binary. The shrunk
# inputs land in out/crashes-min/.
# Usage: crash-report.sh CAMPAIGN_OUT
set -u
cd "$(dirname "$0")"
OUT=$1
RF=$HOME/ch17-bin/rfuzz-inline
M=out/crashes-min
rm -rf $M; mkdir -p $M
# The smallest saved input for each signature (file names carry the
# signature's hash).
for f in $(ls -S -r "$OUT"/lane*/*/[abc]*/crashes/* | grep -v txt); do
  h=$(basename "$f")
  [ -e "$M/$h" ] || cp "$f" "$M/$h"
done
for f in $M/*; do
  t=$(basename "$f" | cut -d- -f1)
  echo "======== $(basename "$f") (target $t)"
  timeout 600 $RF min "$t" "$f" "$f.min"
  echo "-- shrunk input, hex"
  od -A d -t x1 "$f.min" | head -40
  echo "-- replay"
  $RF run "$t" "$f.min" | tail -40
done

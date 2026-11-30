#!/bin/sh
# Chapter 17: the three routes on the same targets with the same budget.
#   a  libFuzzer (libfuzzer-sys), b  rfuzz (our SanitizerCoverage
#   fuzzer), c  the structure-aware generator, no guidance.
# Each target: 16 seed inputs from the generator (a and b start from
# them), then every route RUNS times for SECS seconds, pinned to CPU.
# Coverage is counted the same way for all three: edges of rnet (and the
# targets) reached, from rfuzz's inline-8bit-counters build (a's corpus
# is replayed through it; b and c count as they run).
# Usage: campaign.sh OUT CPU SECS RUNS TARGET...
set -u
cd "$(dirname "$0")"
OUT=$1; CPU=$2; SECS=$3; RUNS=$4; shift 4
F=$HOME/code/rnet/fuzz
# RF, LF: the binaries (default: the fuzz workspace's builds).
RF=${RF:-$F/target/inline/release/rfuzz}
LF=${LF:-$F/libfuzzer/target/release/rnet-libfuzzer}
PIN="taskset -c $CPU"
mkdir -p "$OUT"
echo "# rfuzz $(sha256sum < "$RF" | cut -c1-12)," \
  "libfuzzer $(sha256sum < "$LF" | cut -c1-12), cpu $CPU," \
  "$SECS s x $RUNS runs" >> "$OUT/results.txt"
for t in "$@"; do
  rm -rf "${OUT:?}/$t"
  S=$OUT/$t/seeds
  mkdir -p "$S"
  $RF seeds "$t" "$S" --n 16 --seed 100
  case $t in stack | frag) L=8192 ;; *) L=1600 ;; esac
  for r in $(seq 1 "$RUNS"); do
    D=$OUT/$t/a$r
    mkdir -p "$D/corpus"
    RNET_TARGET=$t RNET_CRASHES=$D/crashes $PIN $LF -max_total_time="$SECS" \
      -max_len=$L -seed="$r" -timeout=10 -print_final_stats=1 \
      "$D/corpus" "$S" > "$D.log" 2>&1
    execs=$(awk '/number_of_executed_units/ {print $2}' "$D.log")
    eps=$(awk '/average_exec_per_sec/ {print $2}' "$D.log")
    lfcov=$(grep -E "DONE|INITED" "$D.log" | tail -1 |
      sed 's/.*cov: \([0-9]*\).*/\1/')
    edges=$($PIN $RF cov "$t" "$D/corpus" | sed 's/.*edges=\([0-9]*\).*/\1/')
    bugs=$(ls "$D/crashes" 2>/dev/null | grep -vc txt)
    echo "RESULT run=$r engine=libfuzzer target=$t secs=$SECS execs=$execs" \
      "eps=$eps edges=$edges lfcov=$lfcov bugs=$bugs" >> "$OUT/results.txt"
    D=$OUT/$t/b$r
    $PIN $RF fuzz "$t" --secs "$SECS" --seed "$r" --corpus "$D/corpus" \
      --crashes "$D/crashes" "$S" > "$D.log" 2>&1
    grep "^RESULT" "$D.log" | sed "s/^RESULT /RESULT run=$r /" \
      >> "$OUT/results.txt"
    D=$OUT/$t/c$r
    $PIN $RF gen "$t" --secs "$SECS" --seed "$r" --crashes "$D/crashes" \
      > "$D.log" 2>&1
    grep "^RESULT" "$D.log" | sed "s/^RESULT /RESULT run=$r /" \
      >> "$OUT/results.txt"
  done
done
echo "# done $(date -u +%H:%M)" >> "$OUT/results.txt"

#!/bin/sh
# Builds rfuzz three ways, each in its own target folder (cargo does not
# see the wrapper's flags, so builds must not share one):
#   target/guard   trace-pc-guard: a call into our Rust per edge
#   target/inline  inline-8bit-counters: a byte increment per edge
#   target/plain   no coverage (route c's own speed)
# All three: comparison tracing, debug assertions and overflow checks.
# Then fmt, clippy and the tests, as rnet's check.sh does (NOCHECK=1
# skips them).
# Usage: ./build.sh [guard|inline|plain ...]   (default: inline plain)
set -e
cd "$(dirname "$0")"
[ $# -gt 0 ] || set -- inline plain
COMMON="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3"
COMMON="$COMMON -Cllvm-args=-sanitizer-coverage-trace-compares"
for kind in "$@"; do
  case $kind in
  guard) SANCOV="$COMMON -Cllvm-args=-sanitizer-coverage-trace-pc-guard" ;;
  inline)
    SANCOV="$COMMON -Cllvm-args=-sanitizer-coverage-inline-8bit-counters" ;;
  plain) SANCOV="" ;;
  *) echo "build.sh: guard, inline or plain" >&2; exit 2 ;;
  esac
  export SANCOV
  RUSTC_WRAPPER="$PWD/sancov-rustc.sh" CARGO_TARGET_DIR="target/$kind" \
    cargo build -q --release -p rfuzz
  ls -l "target/$kind/release/rfuzz" | awk -v k="$kind" '{print k, $5, $NF}'
done
[ -z "$NOCHECK" ] || exit 0
cargo fmt --all --check
cargo clippy -q --release --all-targets -- -D warnings
cargo test -q --release 2>&1 | grep -E "^test result|FAILED|panicked" || true

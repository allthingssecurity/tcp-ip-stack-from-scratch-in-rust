#!/bin/sh
# Builds a copy of ~/code/rnet with churn.patch and fair.patch applied,
# outside the shared tree, runs rnet's tests on it, then bigfiles.sh
# against the unpatched and the patched rginx in turn, ROUNDS times.
# Usage: sh try-fair.sh [ROUNDS]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
COPY=$HOME/lead-rnet-ch16-fair
rm -rf "$COPY"; mkdir -p "$COPY"
(cd "$HERE/../../rnet" && tar --exclude target -cf - .) | tar -xf - -C "$COPY"
cd "$COPY"
patch -p1 -s < "$HERE/churn.patch"
patch -p1 -s < "$HERE/fair.patch"
cargo build -q --release -p rginx
cargo test -q --release --workspace 2>&1 |
  grep -E "^test result|FAILED|panicked" | grep -v " 0 passed" || true
for r in $(seq "${1:-3}"); do
  echo "== round $r: unpatched"
  sh "$HERE/../bigfiles.sh"
  echo "== round $r: churn.patch + fair.patch"
  BIN=$COPY/target/release sh "$HERE/../bigfiles.sh"
done

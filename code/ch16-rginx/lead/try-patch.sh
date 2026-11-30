#!/bin/sh
# Builds a copy of ~/code/rnet with churn.patch applied, outside the
# shared tree, runs rnet's tests on it, then churn.sh against its rginx.
# Usage: sh try-patch.sh [SECS] [MAX-SOCKETS...]
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
COPY=$HOME/lead-rnet-ch16
rm -rf "$COPY"; mkdir -p "$COPY"
(cd "$HERE/../../rnet" && tar --exclude target -cf - .) | tar -xf - -C "$COPY"
cd "$COPY"
patch -p1 < "$HERE/churn.patch"
cargo build -q --release -p rginx
cargo test -q --release --workspace 2>&1 |
  grep -E "^test result|FAILED|panicked" | grep -v " 0 passed" || true
BIN=$COPY/target/release sh "$HERE/../churn.sh" "$@"

#!/bin/sh
# Build rnet and its programs, then run its tests.
set -e
cd "$(dirname "$0")/../rnet"
cargo build --release
cargo test --release -q 2>&1 | grep "test result" | grep -v " 0 passed"

#!/bin/sh
# Build rnet and its programs, then run its tests. The first build
# downloads the one dependency (libc) from crates.io.
set -e
cd "$(dirname "$0")/../rnet"
cargo build --release
cargo test --release -q 2>&1 | grep "test result" | grep -v " 0 passed"

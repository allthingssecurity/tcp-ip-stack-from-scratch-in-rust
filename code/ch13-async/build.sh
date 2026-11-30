#!/bin/sh
# Build rnet and its programs (rhttpd, kvring and their kernel-socket
# twins among them), then run the tests; tests/exec.rs is this chapter's.
set -e
cd "$(dirname "$0")/../rnet"
cargo build --release
cargo test --release -q 2>&1 | grep "test result" | grep -v " 0 passed"

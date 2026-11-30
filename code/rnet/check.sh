#!/bin/sh
# What every chapter runs before calling a change done: formatting,
# lints with warnings as errors, the unit and loopback tests, and a
# release build of the stack and its apps.
set -e
cd "$(dirname "$0")"
cargo fmt --all --check
cargo clippy -q --workspace --all-targets --release -- -D warnings
# The summary lines that ran something, then again for the exit status.
cargo test -q --workspace --release 2>&1 |
  grep -E "^test result|FAILED|panicked" | grep -v " 0 passed" || true
cargo test -q --workspace --release >/dev/null 2>&1
cargo build -q --workspace --release
ls target/release | grep -E "^r[a-z]+$" | tr "\n" " "; echo

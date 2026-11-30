#!/bin/sh
# Builds route (a). Instrumentation as cargo-fuzz sets it up with
# "--sanitizer none", applied to rnet and the targets only (the same
# wrapper as rfuzz), plus libFuzzer's PC table. Every flag here is a
# stable -C flag: no nightly and no RUSTC_BOOTSTRAP. CXX picks the C++
# compiler that builds libFuzzer (default: c++, which is g++).
set -e
cd "$(dirname "$0")"
SANCOV="-Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=3"
SANCOV="$SANCOV -Cllvm-args=-sanitizer-coverage-inline-8bit-counters"
SANCOV="$SANCOV -Cllvm-args=-sanitizer-coverage-pc-table"
SANCOV="$SANCOV -Cllvm-args=-sanitizer-coverage-trace-compares"
export SANCOV
RUSTC_WRAPPER="$PWD/../sancov-rustc.sh" cargo build -q --release
ls -l target/release/rnet-libfuzzer | awk '{print $5, $NF}'

#!/bin/sh
# Chapter 14: build rnet, the XDP program and its loader (Aya), and the
# measuring tool. Needs code/lab/inside-xdp-setup.sh once per VM.
set -e
cd "$(dirname "$0")"
(cd ../rnet && cargo build -q --release)
sh ../rnet/xdp/build.sh
(cd udpbench && cargo build -q --release && cargo fmt --check &&
  cargo clippy -q --release -- -D warnings)
ls -l ../rnet/target/release/rping ../rnet/target/release/recho \
  udpbench/target/release/udpbench

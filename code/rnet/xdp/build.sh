#!/bin/sh
# Build the XDP program (eBPF target) and its loader, then check both.
# Needs code/lab/inside-xdp-setup.sh (rust-1.97-src, bpf-linker).
# RUSTC_BOOTSTRAP=1 lets Ubuntu's stable rustc use -Z build-std, which
# builds `core` for the eBPF target from source; it is set for the eBPF
# crate only.
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.local/bin:$PATH"
(cd ebpf && RUSTC_BOOTSTRAP=1 cargo build -q --release &&
  cargo fmt --check)
(cd loader && cargo build -q --release && cargo fmt --check &&
  cargo clippy -q --release -- -D warnings)
ls -l target-ebpf/bpfel-unknown-none/release/rnet-steer \
  loader/target/release/rnet-xdp

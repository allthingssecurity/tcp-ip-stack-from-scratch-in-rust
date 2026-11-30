#!/bin/sh
# Build the XDP program and its loader.
#   TOOLCHAIN=ubuntu  (default) Ubuntu's rustc-1.97 + rust-1.97-src; cargo's
#                     -Z build-std is unlocked with RUSTC_BOOTSTRAP=1.
#   TOOLCHAIN=nightly rustup's pinned nightly with rust-src.
# Both need bpf-linker (code/lab/inside-xdp-setup.sh installs it).
set -e
cd "$(dirname "$0")"
export PATH="$HOME/.local/bin:$PATH"
case ${TOOLCHAIN:-ubuntu} in
  ubuntu)  (cd xsk-ebpf && RUSTC_BOOTSTRAP=1 cargo build -q --release) ;;
  nightly) (cd xsk-ebpf && ~/.cargo/bin/cargo +nightly-2026-11-25 build -q --release) ;;
esac
(cd xsk && cargo build -q --release)
ls -l target-ebpf/bpfel-unknown-none/release/xsk-steer target/release/xsk

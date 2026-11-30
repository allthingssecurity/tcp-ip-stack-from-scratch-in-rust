#!/bin/sh
# Chapter 14: what the Rust/Aya side costs. Clean builds of the XDP
# program and its loader, timed, then sizes, lines and `unsafe` counts of
# the AF_XDP device and the XDP crates (comments and blank lines left
# out of "code lines").
# Usage: sh cost.sh
set -e
cd "$(dirname "$0")/../rnet"
export PATH="$HOME/.local/bin:$PATH"
T="/usr/bin/time -f %e_s_wall_%M_KB_peak"
echo "== rustc: $(rustc --version); bpf-linker $(bpf-linker --version | awk '{print $2}')"
(cd xdp/ebpf && cargo clean -q && echo "== eBPF program (RUSTC_BOOTSTRAP=1, -Z build-std=core), clean:" &&
  RUSTC_BOOTSTRAP=1 $T cargo build -q --release 2>&1 | tail -1)
(cd xdp/loader && cargo clean -q && echo "== loader (aya 0.14.0), clean:" &&
  $T cargo build -q --release 2>&1 | tail -1)
cargo clean -q
echo "== rnet and its apps (libc only), clean:"
$T cargo build -q --release 2>&1 | tail -1
echo "== sizes (bytes)"
ls -l xdp/target-ebpf/bpfel-unknown-none/release/rnet-steer \
  xdp/loader/target/release/rnet-xdp target/release/rping \
  target/release/recho | awk '{print $5, $9}'
llvm-objdump -h xdp/target-ebpf/bpfel-unknown-none/release/rnet-steer |
  awk '$2 == "xdp" {print "xdp section (the program): " strtonum("0x" $3) " bytes, " strtonum("0x" $3) / 8 " instructions"}'
echo "== packages in Cargo.lock: XDP side $(grep -c '^name' xdp/ebpf/Cargo.lock) (eBPF), $(grep -c '^name' xdp/loader/Cargo.lock) (loader); rnet: $(grep -c '^name' Cargo.lock)"
echo "== lines: all, code (no comments or blanks), unsafe blocks"
for f in src/dev/xsk.rs src/dev/net.rs src/dev/tap.rs src/dev/mod.rs \
  xdp/ebpf/src/main.rs xdp/loader/src/main.rs; do
  printf "%-26s %5s %5s %3s\n" "$f" "$(wc -l < $f)" \
    "$(grep -v -E '^\s*(//|$)' $f | wc -l)" "$(grep -c 'unsafe {' $f || true)"
done

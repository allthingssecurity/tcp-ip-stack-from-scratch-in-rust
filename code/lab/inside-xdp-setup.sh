#!/bin/sh
# Runs inside a lab VM after inside-vm-setup.sh, for chapters 14-16 (AF_XDP):
# what the XDP program needs on top of the base lab.
#  - rust-$RUST-src: the eBPF target ships without a precompiled `core`, so
#    cargo builds it from these sources (-Z build-std, unlocked on Ubuntu's
#    stable rustc with RUSTC_BOOTSTRAP=1; see code/ch00-probe/build-xsk.sh);
#  - bpf-linker, Aya's linker for eBPF crates (a static release binary, so
#    nothing is compiled against LLVM here);
#  - clang/llvm/libbpf-dev for the C comparison program and bpftool-free
#    checks with `ip link set ... xdpdrv obj`.
# NIGHTLY=1 also installs rustup with a pinned nightly (for aya >= 0.15,
# which needs rustc 1.98).
set -e
RUST=${RUST:-1.97}
LINKER_TAG=${LINKER_TAG:-v0.13.0}
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
sudo -E apt-get install -y -qq "rust-$RUST-src" zstd clang llvm libbpf-dev \
  >/dev/null
mkdir -p ~/.local/bin
if ! ~/.local/bin/bpf-linker --version 2>/dev/null | grep -q "${LINKER_TAG#v}"; then
  curl -sSfL "https://github.com/aya-rs/bpf-linker/releases/download/$LINKER_TAG/bpf-linker-x86_64-unknown-linux-musl.tar.zst" |
    zstd -dc | tar -x -C ~/.local/bin
fi
if [ "${NIGHTLY:-0}" = 1 ]; then
  [ -x ~/.cargo/bin/rustup ] ||
    curl -sSf https://sh.rustup.rs | sh -s -- -y -q --profile minimal \
      --default-toolchain none --no-modify-path
  ~/.cargo/bin/rustup toolchain install nightly-2026-11-25 --profile minimal \
    --component rust-src >/dev/null 2>&1
  ~/.cargo/bin/rustc +nightly-2026-11-25 --version
fi
rustc --version; ~/.local/bin/bpf-linker --version; clang --version | head -1
ls -d /usr/lib/rust-"$RUST"/lib/rustlib/src/rust/library

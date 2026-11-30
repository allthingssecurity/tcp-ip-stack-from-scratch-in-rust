#!/bin/sh
# Runs inside the lab VM (Ubuntu 24.04): swap for the Rust compiler on a
# 1 GB machine, Ubuntu's own Rust toolchain, and the tools the book uses to
# watch and load the stack: tcpdump/tshark for captures, iproute2 for TAP
# devices, namespaces and netem, the kernel's servers and clients to talk to
# (nginx, redis-cli, nc, curl, iperf3, wrk, h2load), and bpftrace/perf to see
# what the kernel's stack does.
set -e
RUST=${RUST:-1.97}     # rustc-1.97 and cargo-1.97 are in noble-updates
if ! swapon --show | grep -q /swapfile; then
  sudo fallocate -l 2G /swapfile && sudo chmod 600 /swapfile
  sudo mkswap /swapfile >/dev/null && sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab >/dev/null
fi
# Noninteractive: tshark asks whether non-root users may capture and iperf3
# whether to start a daemon; the defaults (no, no) are what we want.
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_SUSPEND=1
sudo apt-get update -qq
sudo -E apt-get install -y -qq \
  build-essential pkg-config git "rustc-$RUST" "cargo-$RUST" \
  "rustfmt-$RUST" "rust-$RUST-clippy" \
  tcpdump tshark iproute2 iputils-ping iputils-arping ethtool \
  iperf3 nginx redis-tools netcat-openbsd curl jq wrk nghttp2-client \
  hping3 xdp-tools rt-tests bpftrace python3 \
  linux-tools-common "linux-tools-$(uname -r)" >/dev/null
# nginx is a peer we start when a chapter needs it, not a resident service.
sudo systemctl disable --now nginx >/dev/null 2>&1 || true
# Ubuntu installs the versioned toolchain under /usr/lib/rust-$RUST/bin;
# plain `cargo`, `rustc`, `rustfmt` and `cargo clippy` point there.
for b in /usr/lib/rust-"$RUST"/bin/*; do
  sudo ln -sf "$b" /usr/local/bin/"$(basename "$b")"
done
echo "kernel $(uname -r)"
rustc --version; cargo --version; rustfmt --version; cargo clippy --version
tcpdump --version 2>&1 | head -1; tshark --version | head -1
iperf3 --version | head -1; nginx -v 2>&1; dpkg-query -W xdp-tools wrk nghttp2-client
bpftrace --version; ethtool --version

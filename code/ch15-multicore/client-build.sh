#!/bin/sh
# Chapter 15, on the client VM: build what the client side needs, rnet's
# apps (kvring-k) and chapter 14's udpbench. No XDP here.
set -e
cd "$(dirname "$0")"
(cd ../rnet && cargo build -q --release)
(cd ../ch14-afxdp/udpbench && cargo build -q --release)
ls -l ../rnet/target/release/kvring-k ../ch14-afxdp/udpbench/target/release/udpbench

#!/bin/sh
# Chapter 16, on the client VM: wrk2 (build-wrk2.sh), and kvring-k, the
# kernel-side Redis-compatible server from chapter 13, as rginx's /kv/
# upstream for SECS seconds, with the key the kv load asks for.
# Usage: sh client-prep.sh [SECS]
set -e
cd "$(dirname "$0")"
[ -x ~/bin/wrk2 ] || sh build-wrk2.sh
(cd ../rnet && cargo build -q --release -p kvring)
pkill -x kvring-k 2>/dev/null || true
nohup timeout "${1:-14400}" ../rnet/target/release/kvring-k 0.0.0.0:6379 \
  >/dev/null 2>&1 &
sleep 1
redis-cli SET k1 "hello, world"
redis-cli GET k1

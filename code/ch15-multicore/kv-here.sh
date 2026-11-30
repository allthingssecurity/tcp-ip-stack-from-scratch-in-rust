#!/bin/sh
# Chapter 15, on the client VM: kvring-k (chapter 13's Redis-compatible
# server on the kernel's sockets) for SECS seconds, for rnet's outgoing
# connections to talk to.
# Usage: sh kv-here.sh [SECS] [PORT]
cd "$(dirname "$0")"
timeout "${1:-60}" ../rnet/target/release/kvring-k "0.0.0.0:${2:-6379}" \
  >/dev/null 2>&1 &
sleep 1
echo "kvring-k on port ${2:-6379}: $(printf 'PING\r\n' | nc -N -w 1 127.0.0.1 "${2:-6379}")"

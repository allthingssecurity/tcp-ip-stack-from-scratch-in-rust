#!/bin/sh
# Chapter 16, on the server: one server for rate1m.sh, alone on the VM for
# SECS seconds (nginx with one worker, or rginx on one AF_XDP lane), with
# its counters at the end.
# Usage: sh rate1m-server.sh nginx|rginx-xsk SECS
cd "$(dirname "$0")"
QUEUES=1 KV=none UPSTREAM=${UPSTREAM:-10.0.0.1:6379} \
  sh bench-server.sh "$1" "$2" 2>&1 | grep -v -E "^(cpu|t )"

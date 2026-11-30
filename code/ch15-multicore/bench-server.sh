#!/bin/sh
# Chapter 15 measurement, server side: one server on N queues for SECS
# seconds while stat-log.sh samples every CPU of the VM.
#   rnet   rhttpd on rnet, AF_XDP zero-copy, a stack per queue (server.sh)
#   nginx  nginx, N workers, on the VM's own address, port 8080
#   recho  recho on rnet (UDP echo, port 7), a stack per queue
# rnet's TCP switches as in chapters 13 and 14: Nagle off, delayed ACK
# 40 ms. The NIC must have N queues already (nic-setup.sh N).
# Usage: sudo sh bench-server.sh MODE N SECS
set -e
cd "$(dirname "$0")"
MODE=${1:?usage: bench-server.sh MODE N SECS}; N=${2:?N}; SECS=${3:-50}
mkdir -p out
sh stat-log.sh "$SECS" > out/stat-server.txt &
S=$!
echo "== $MODE on $N queues, $(date -u +%FT%TZ), $SECS s"
case $MODE in
rnet)
  sh server.sh zc "$N" rhttpd --stats -w "$SECS" \
    --tcp nagle=off,delayed_ack=40ms ;;
nginx)
  sh nginx.sh "$N" "$SECS" ;;
recho)
  sh server.sh zc "$N" recho -q --stats -w "$SECS" ;;
esac
wait $S
echo "== /proc/stat samples"
cat out/stat-server.txt

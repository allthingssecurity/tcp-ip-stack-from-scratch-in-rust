#!/bin/sh
# Chapter 15: which socket options nginx sets on its listening sockets
# with the configuration of nginx.sh (reuseport, pinned workers): strace
# every setsockopt(2) of the master and the workers for a few seconds.
# Usage: sudo sh nginx-sockopts.sh N
cd "$(dirname "$0")/.."
N=${1:-4}
sh nginx.sh "$N" 1 >/dev/null 2>&1   # writes /tmp/ch15-nginx.conf
# strace follows nginx's daemon and workers until they exit: background.
strace -f -qq -e trace=setsockopt -o /tmp/ch15-nginx-strace.txt \
  nginx -c /tmp/ch15-nginx.conf &
sleep 3
kill "$(cat /tmp/ch15-nginx.pid)"
wait
nginx -v 2>&1
sed 's/^[0-9]* *//' /tmp/ch15-nginx-strace.txt | sort | uniq -c

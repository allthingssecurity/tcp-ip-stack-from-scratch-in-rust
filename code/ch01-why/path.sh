#!/bin/sh
# Chapter 1: the kernel path of one request, as kernel stacks. bpftrace
# records where tcp_v4_rcv() and the epoll wakeup are called from while
# curl fetches the welcome page once.
. "$(dirname "$0")/lab.sh"
up
bpftrace $HERE/path.bt > $OUT/path.txt 2>&1 &
BT=$!
for i in $(seq 1 30); do
  grep -q Attaching $OUT/path.txt && break
  sleep 1
done
sleep 2
say ip netns exec c curl -s -o /dev/null http://$SRV/
ip netns exec c curl -s -o /dev/null -w "HTTP %{http_code}\n" http://$SRV/
sleep 0.5
kill -INT $BT
wait $BT || true
say bpftrace path.bt
cat $OUT/path.txt
down

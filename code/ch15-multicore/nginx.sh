#!/bin/sh
# Chapter 15: nginx with N workers on the kernel's stack, the opponent of
# rnet on N queues. Worker i is pinned to the CPU of receive queue i's
# interrupt (the CPUs rnet's stacks use), and each worker has its own
# listening socket (reuseport), so the kernel spreads connections over
# them by a hash of the 4-tuple, as the NIC spreads them over queues.
# The 13-byte page is the one rhttpd serves at /.
# Usage: sudo sh nginx.sh N SECS
cd "$(dirname "$0")"
N=${1:?usage: nginx.sh N SECS}; SECS=${2:?SECS}
CPUS=$(sh queue-cpus.sh "$N")
MASKS=""
for c in $(echo "$CPUS" | tr , ' '); do
  # nginx wants one bit mask per worker, highest CPU first.
  m=1; i=0
  while [ $i -lt "$c" ]; do m="${m}0"; i=$((i + 1)); done
  MASKS="$MASKS $m"
done
cat > /tmp/ch15-nginx.conf <<CONF
worker_processes $N;
worker_cpu_affinity$MASKS;
pid /tmp/ch15-nginx.pid;
error_log /tmp/ch15-nginx-error.log;
worker_rlimit_nofile 65536;
events {
    worker_connections 16384;
}
http {
    access_log off;
    keepalive_requests 1000000;
    server {
        listen 8080 reuseport backlog=4096;
        location = / {
            default_type text/plain;
            return 200 "hello, world\n";
        }
    }
}
CONF
echo "== nginx: $N workers on CPUs $CPUS (worker_cpu_affinity$MASKS)"
nginx -c /tmp/ch15-nginx.conf
sleep "$SECS"
kill "$(cat /tmp/ch15-nginx.pid)"
sleep 1

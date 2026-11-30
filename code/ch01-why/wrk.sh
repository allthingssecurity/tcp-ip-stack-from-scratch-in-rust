#!/bin/sh
# wrk from namespace c, pinned to CPU 1: ./wrk.sh keepalive|close SECONDS
if [ "$1" = close ]; then
  exec ip netns exec c taskset -c 1 wrk -t1 -c10 -d"$2"s \
    -H "Connection: close" http://10.0.9.1/
fi
exec ip netns exec c taskset -c 1 wrk -t1 -c10 -d"$2"s http://10.0.9.1/

#!/bin/sh
# Pipelined requests against rhttpd with rnet's Nagle and delayed ACK
# switched on and off (chapter 9 owns both):
#  1. h2load --h1 -m 16 with each combination; rhttpd's own count of the
#     requests it answered next to h2load's count of 2xx statuses;
#  2. pipecheck.py, which parses the byte stream itself, with Nagle on
#     and off;
#  3. one connection, 64 requests 16 deep, ten times with Nagle off and
#     on, and the capture's 40 ms gaps;
#  4. h2load against splitstatus.py, a server that cuts its status line
#     in two: h2load's 2xx counter counts the pieces.
# Usage: sh stall.sh
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
sh ../lab/tap-up.sh >/dev/null
for tcp in "nagle=on,delayed_ack=40ms" "nagle=off,delayed_ack=40ms" \
           "nagle=on,delayed_ack=off" "nagle=off,delayed_ack=off"; do
  $BIN/rhttpd --seed 1 -w 6 --stats --tcp $tcp > $OUT/stall-srv.txt 2>&1 &
  sleep 0.5
  echo "-- rhttpd --tcp $tcp; h2load --h1 -n 20000 -c 10 -m 16"
  h2load --h1 -n 20000 -c 10 -m 16 http://10.0.0.2/ |
    grep -E "^(finished|status)|time for request"
  wait
  grep -E "requests|delayed_acks|window_probes|retrans" $OUT/stall-srv.txt ||
    true
done
for tcp in nagle=on nagle=off; do
  $BIN/rhttpd --seed 1 -w 20 --tcp $tcp > $OUT/stall-srv.txt 2>&1 &
  sleep 0.5
  echo "-- rhttpd --tcp $tcp; pipecheck.py 10.0.0.2 2000 10 16"
  timeout 60 python3 pipecheck.py 10.0.0.2 2000 10 16
  wait
  grep requests $OUT/stall-srv.txt
done
# 10 runs each way; with Nagle on, the capture keeps every run, and the
# lines around each gap over 30 ms are printed.
for tcp in nagle=off,delayed_ack=40ms nagle=on,delayed_ack=40ms; do
  echo "-- one connection, 64 requests 16 deep, 10 runs; --tcp $tcp"
  $BIN/rhttpd --seed 1 -w 8 --tcp $tcp > /dev/null 2>&1 &
  sleep 0.5
  case $tcp in nagle=on*)
    sudo tcpdump --immediate-mode -U -n -tt -S -s 128 -i tap0 \
      -w $OUT/ch13-stall.pcap tcp 2>/dev/null &
    sleep 1 ;;
  esac
  for i in 1 2 3 4 5 6 7 8 9 10; do
    h2load --h1 -n 64 -c 1 -m 16 http://10.0.0.2/ | awk '/^finished/ {
      printf "%s ", $3}'
  done
  echo
  case $tcp in nagle=on*)
    sleep 0.5; sudo pkill -INT -x tcpdump || true ;;
  esac
  wait
done
echo "-- gaps over 30 ms in the capture, with the segment before each"
tcpdump -n -ttt -S -r $OUT/ch13-stall.pcap 2>/dev/null | awk '
  { split($1, t, ":"); d = t[3] + 0 }
  d > 0.030 { print prev; print }
  { prev = $0 }' | cut -c1-150
echo "-- h2load's status counter: 100 requests, status line in two pieces"
for cut in 14 10; do
  python3 splitstatus.py $((8080 + cut)) $cut &
  P=$!
  sleep 0.5
  echo "cut after $cut bytes:" \
    "$(python3 -c "print(repr(b'HTTP/1.1 200 OK'[:$cut]))")"
  h2load --h1 -n 100 -c 1 http://127.0.0.1:$((8080 + cut))/ |
    grep -E "^(requests|status)"
  kill $P; wait $P 2>/dev/null || true
done

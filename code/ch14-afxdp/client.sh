#!/bin/sh
# Chapter 14, the client side (another VM in the same VPC): ping rnet's
# alias IP, send it UDP, and capture what the client's kernel sends and
# gets (on the server, tcpdump never sees the frames XDP redirects).
# Usage: sh client.sh TARGET [ping|all] [PORT]
T=${1:?usage: client.sh TARGET [ping|all] [PORT]}; WHAT=${2:-all}
PORT=${3:-7}
IF=$(ip -4 route show default | awk '{print $5; exit}')
OUT=$(dirname "$0")/out; mkdir -p "$OUT"
sudo tcpdump -n -tt -i "$IF" -w "$OUT/ch14-client-$WHAT.pcap" "host $T" \
  2>/dev/null &
sleep 1
echo "-- ping -c 3 $T"
ping -c 3 -i 0.5 "$T"
if [ "$WHAT" = all ]; then
  echo "-- echo hello | nc -u -w 1 $T $PORT"
  echo hello | nc -u -w 1 "$T" "$PORT"
  echo "-- 1400 bytes"
  head -c 1400 /dev/zero | tr '\0' x | nc -u -w 1 "$T" "$PORT" | wc -c
fi
sleep 1
sudo pkill -INT -x tcpdump || true
sleep 1
echo "== tcpdump -n -tt -r ch14-client-$WHAT.pcap (on the client)"
tcpdump -n -tt -r "$OUT/ch14-client-$WHAT.pcap" 2>/dev/null

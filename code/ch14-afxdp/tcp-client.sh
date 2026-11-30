#!/bin/sh
# Chapter 14, TCP over AF_XDP, the client side (another VM in the same
# VPC): curl against rhttpd on rnet's alias IP, and nc against recho -t,
# with the client's own capture (on the server, tcpdump never sees the
# frames the XDP program redirects).
# Usage: sh tcp-client.sh TARGET http|echo [PORT]
T=${1:?usage: tcp-client.sh TARGET http|echo [PORT]}; WHAT=${2:-http}
IF=$(ip -4 route show default | awk '{print $5; exit}')
OUT=$(dirname "$0")/out; mkdir -p "$OUT"
# gve takes its link down when an XDP program is attached and when a
# zero-copy socket binds: wait until the server answers (war story 4).
for i in $(seq 30); do
  if [ "$WHAT" = http ]; then
    curl -s -m 1 -o /dev/null "http://$T/" && break
  else
    echo x | nc -N -w 1 "$T" "${3:-7}" >/dev/null 2>&1 && break
  fi
  sleep 1
done
echo "ready after $i"
sudo tcpdump -n -tt -i "$IF" -w "$OUT/ch14-tcp-$WHAT.pcap" "host $T" \
  2>/dev/null &
sleep 1
if [ "$WHAT" = http ]; then
  U=http://$T
  echo "-- curl -si $U/"
  curl -si "$U/" | tr -d '\r'
  echo "-- curl -sv $U/ $U/1k (two requests, one connection)"
  curl -sv -o /dev/null -o /dev/null "$U/" "$U/1k" 2>&1 | tr -d '\r' |
    grep -E "^\* (Connected|Re-using|Connection #)|^< (HTTP|Content-Length)"
  echo "-- 1 MiB: sha256 of what came, and of what should have come"
  curl -s -w "%{size_download} bytes in %{time_total} s\n" -o "$OUT/1m" "$U/1m"
  sha256sum < "$OUT/1m"
  python3 -c 'import sys; b = bytes(97 + i % 26 for i in range(1 << 20));
sys.stdout.buffer.write(b[:-1] + b"\n")' | sha256sum
else
  P=${3:-7}
  echo "-- echo hello | nc -N $T $P"
  echo hello | nc -N -w 2 "$T" "$P"
  echo "-- 100000 bytes through the echo: sha256 sent, sha256 back"
  head -c 100000 /dev/urandom > "$OUT/echo-in"
  sha256sum < "$OUT/echo-in"
  nc -N -w 3 "$T" "$P" < "$OUT/echo-in" | sha256sum
fi
sleep 1
sudo pkill -INT -x tcpdump || true
sleep 1
echo "== tcpdump -n -tt -r ch14-tcp-$WHAT.pcap (on the client), first lines"
tcpdump -n -tt -r "$OUT/ch14-tcp-$WHAT.pcap" 2>/dev/null | head -${LINES:-24}
N=$(tcpdump -n -r "$OUT/ch14-tcp-$WHAT.pcap" 2>/dev/null | wc -l)
echo "... $N packets"

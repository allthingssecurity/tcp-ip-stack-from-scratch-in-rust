#!/bin/sh
# Chapter 14 HTTP measurement, server side (the n2 or the e2): one
# server for SECS seconds while stat-log.sh samples both CPUs. The
# servers run on CPU 1; the NIC's interrupts go to CPU 0.
#   zc, copy  rhttpd on rnet, AF_XDP on queue 0 (server.sh)
#   tap       rhttpd on rnet on tap0, behind the kernel's forwarding
#   nginx     nginx, one worker, on the VM's own address, port 8080
#   kernel    rhttpd-k, rhttpd's HTTP on the kernel's sockets, port 8081
# rnet's TCP switches as in chapter 13: Nagle off, delayed ACK 40 ms.
# Usage: sudo sh bench-server.sh MODE SECS
set -e
cd "$(dirname "$0")"
. ./lab-env.sh
MODE=${1:?usage: bench-server.sh MODE SECS}; SECS=${2:-50}
BIN=../rnet/target/release
TCP="nagle=off,delayed_ack=40ms"
mkdir -p out
sh stat-log.sh "$SECS" > out/stat-server.txt &
S=$!
echo "== $MODE on $IF ($DRIVER), $(date -u +%FT%TZ), $SECS s"
case $MODE in
zc|copy)
  PIN=1 sh server.sh "$MODE" rhttpd --stats -w "$SECS" --tcp "$TCP" ;;
tap)
  # tap-up.sh gives tap0 to $SUDO_USER, which sudo -u would make root.
  sudo -u "$SUDO_USER" env SUDO_USER="$SUDO_USER" sh tap-fwd.sh up
  TAP_NET="--dev tap0 --ip $ALIAS --prefix 32 --gw 10.0.0.1 \
--gw-mac 02:00:00:00:00:01 --mtu $MTU"
  # Where a forwarded frame can be dropped: the per-CPU backlog that
  # frames written to a TAP wait in (softnet_stat, second column) and
  # the NIC's queue discipline.
  echo "softnet_stat before: $(cut -d' ' -f1-2 /proc/net/softnet_stat |
    tr '\n' ' ')"
  sudo -u "$SUDO_USER" taskset -c 1 $BIN/rhttpd $TAP_NET --stats \
    -w "$SECS" --tcp "$TCP"
  echo "softnet_stat after:  $(cut -d' ' -f1-2 /proc/net/softnet_stat |
    tr '\n' ' ')"
  ip -s link show tap0 | sed -n '/RX:/,$p'
  tc -s qdisc show dev "$IF" | grep -E "^qdisc|dropped" | head -4 ;;
nginx)
  python3 -c 'import sys; b = bytes(97 + i % 26 for i in range(16384));
sys.stdout.buffer.write(b[:-1] + b"\n")' > /tmp/ch14-16k
  nginx -c "$PWD/nginx-n2.conf"
  sleep "$SECS"
  kill "$(cat /tmp/ch14-nginx.pid)" ;;
kernel)
  sudo -u "$SUDO_USER" taskset -c 1 $BIN/rhttpd-k "0.0.0.0:8081" &
  K=$!
  sleep "$SECS"
  kill $K ;;
esac
wait $S
echo "== /proc/stat samples"
cat out/stat-server.txt

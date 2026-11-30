#!/bin/sh
# Chapter 17: a SYN flood against one listener, and a client that tries
# to connect during it. Run with sudo (hping3, netns, sysctl).
#
#   sudo sh flood.sh TARGET COOKIES RATE NAME
#     TARGET   rnet: recho on tap0 (10.0.0.2), the flood and the client
#                    on the kernel's side (10.0.0.1)
#              linux: ksrv.py in network namespace b (10.0.3.2), the
#                    flood and the client in namespace a (10.0.3.1)
#     COOKIES  off | on   (rnet: --tcp syn_cookies=...; Linux:
#                          net.ipv4.tcp_syncookies = 0 or 1)
#     RATE     u1000: one SYN every 1000 us; flood: as fast as hping3
#              can; none: no flood (the baseline)
#     NAME     output files out/NAME-*.txt
#
# The flood's sources are random (hping3 --rand-source). The listener's
# SYN-ACKs to them go to its gateway (the kernel's 10.0.0.1, or
# namespace a), which does not forward them and sends no ICMP: as on the
# Internet, nothing ever answers. Both listeners have a backlog of 16.
set -e
cd "$(dirname "$0")"
TARGET=$1 COOKIES=$2 RATE=$3 NAME=$4
U=${SUDO_USER:?run with sudo}
OUT=$PWD/out; mkdir -p "$OUT"
P=$OUT/$NAME
FLOOD_SECS=30
case $RATE in
  flood) HOPT="--flood" ;;
  none) HOPT="" ;;
  *) HOPT="-i $RATE" ;;
esac

flood() {  # flood ADDR [netns]: hping3 for FLOOD_SECS in the background
  if [ "$RATE" = none ]; then return; fi
  $2 timeout -s INT $FLOOD_SECS hping3 -q -S -p 7 --rand-source $HOPT "$1" \
    > "$P-hping.txt" 2>&1 &
  HPID=$!
}

client() {  # client ADDR [netns]: 8 connects, 3 s each, 0.5 s apart
  sleep 3
  $2 python3 connect.py "$1" 7 8 3 0.5 > "$P-client.txt" 2>&1
  [ -z "$HPID" ] || wait $HPID || true
}

HPID=
if [ "$TARGET" = rnet ]; then
  sudo -u "$U" sh ../lab/tap-up.sh >/dev/null
  ip neigh flush dev tap0
  sysctl -qw net.ipv4.ip_forward=0
  [ "$COOKIES" = on ] && C=overflow || C=off
  ip -s link show tap0 | sed -n "3,6p" > "$P-tap.txt"
  sudo -u "$U" ../rnet/target/release/recho -t -q -p 7 -w 38 --stats \
    --tcp syn_cookies=$C > "$P-server.txt" 2>&1 &
  SRV=$!
  sleep 1
  tcpdump -n -U -s 128 -i tap0 -w "$P.pcap" "host 10.0.0.1 and tcp port 7" \
    2>/dev/null &
  CAP=$!
  tcpdump -n -U -i tap0 -w "$P-icmp.pcap" icmp 2>/dev/null &
  CAP2=$!
  sleep 1
  flood 10.0.0.2
  client 10.0.0.2
  wait $SRV || true
  ip -s link show tap0 | sed -n "3,6p" >> "$P-tap.txt"
else
  OUT_SAVE=$OUT
  . ../ref-kernel/netns.sh
  OUT=$OUT_SAVE
  ns_up
  ip -n b route add default via 10.0.3.1
  [ "$COOKIES" = on ] && K=1 || K=0
  ip netns exec b sysctl -qw net.ipv4.tcp_syncookies=$K
  ip netns exec b sysctl net.ipv4.tcp_syncookies net.ipv4.tcp_max_syn_backlog \
    net.core.somaxconn net.ipv4.tcp_synack_retries > "$P-sysctl.txt"
  dmesg | grep -c "SYN flooding" > "$P-dmesg-before.txt" || true
  NSTAT_HISTORY=$OUT/nstat-b ip netns exec b nstat -n
  ip netns exec b python3 ksrv.py 7 16 38 > "$P-server.txt" 2>&1 &
  SRV=$!
  sleep 1
  ip netns exec a tcpdump -n -U -s 128 -i va -w "$P.pcap" \
    "host 10.0.3.1 and tcp port 7" 2>/dev/null &
  CAP=$!
  ip netns exec a tcpdump -n -U -i va -w "$P-icmp.pcap" icmp 2>/dev/null &
  CAP2=$!
  sleep 1
  flood 10.0.3.2 "ip netns exec a"
  client 10.0.3.2 "ip netns exec a"
  wait $SRV || true
  NSTAT_HISTORY=$OUT/nstat-b ip netns exec b nstat -a 2>/dev/null |
    grep -E "Syncookies|ListenOverflows|ListenDrops|ReqQFull|PassiveOpens" \
    >> "$P-server.txt" || true
  dmesg | grep "SYN flooding" | tail -1 >> "$P-server.txt" || true
fi
sleep 0.5
kill -INT $CAP $CAP2 2>/dev/null || true
wait $CAP $CAP2 2>/dev/null || true
[ "$TARGET" = linux ] && ns_down
chmod 644 "$P".pcap "$P-icmp.pcap"
echo "== $NAME ($TARGET, cookies $COOKIES, $RATE)"
cat "$P-client.txt"
[ "$RATE" = none ] || grep -E "packets transmitted" "$P-hping.txt" || true
echo "ICMP on the wire: $(tcpdump -r "$P-icmp.pcap" 2>/dev/null | wc -l)"
if [ "$TARGET" = rnet ]; then
  C="ip_rx|ip_bad_source|tcp_(rx|passive_opens|listen|syncookies)"
  grep -E "$C" "$P-server.txt" || true
  echo "tap0 (RX, then TX; TX dropped: frames the TAP queue lost):"
  cat "$P-tap.txt"
else
  cat "$P-server.txt"
fi

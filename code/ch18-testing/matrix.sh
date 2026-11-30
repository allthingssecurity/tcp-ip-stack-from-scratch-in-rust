#!/bin/sh
# Chapter 18: the interop matrix. rnet on tap0 (10.0.0.2) against the
# kernel's stack (10.0.0.1), one row per setting, each a run:
#  - protocol rows: 1 MB from rnet through the kernel and back (rnc to an
#    echo server, ktest.py echo), and 1 MB from the kernel through rnet
#    and back (ktest.py client to recho -t), through netem: 1% loss and
#    5 ms of delay each way. A row passes when every byte comes back in
#    order. The SYN and SYN-ACK of the second run show what was agreed.
#  - small writes: write 50, write 50, read 100, 200 times (Nagle and
#    delayed ACK), on a clean link;
#  - applications on a clean link: nc, curl, wrk, h2load, redis-cli.
# Usage: sh matrix.sh [protocol] [small] [apps]     (all by default)
set -u
cd "$(dirname "$0")"
HERE=$(pwd)
OUT=$HERE/out; mkdir -p $OUT
B=$HOME/code/rnet/target/release
L="sh ../ch08-retransmit/lossy.sh"
PARTS=${*:-protocol small apps}
sh tap-up.sh > /dev/null
sudo ip neigh flush dev tap0
sudo ethtool -K tap0 gso off gro off > /dev/null
# One segment per packet, or netem drops 64 KB bursts (warstories-ch11.md).
sudo ip link set dev tap0 gso_max_segs 1
sudo sysctl -qw net.ipv4.tcp_no_metrics_save=1
modprobe -n tcp_bbr 2>/dev/null && sudo modprobe tcp_bbr
DEF="net.ipv4.tcp_sack=1 net.ipv4.tcp_timestamps=1 \
net.ipv4.tcp_window_scaling=1 net.ipv4.tcp_congestion_control=cubic"
head -c 1048576 /dev/urandom > $OUT/m-in.bin

# row NAME "KERNEL SYSCTLS" "RNET SWITCHES"
row() {
  name=$1 ksys=$2 rtcp=$3
  sudo sysctl -qw $DEF $ksys
  ropt=""; [ -n "$rtcp" ] && ropt="--tcp $rtcp"
  # rnet sends: rnc -> the kernel's echo -> rnc.
  python3 ktest.py echo 5001 > $OUT/m-echo.txt 2>&1 &
  KE=$!
  # Wait until the echo server listens (a busy VM can take longer than 0.3 s).
  for i in $(seq 50); do ss -ltn '( sport = :5001 )' | grep -q LISTEN && break; sleep 0.1; done
  t0=$(date +%s.%N)
  timeout 90 $B/rnc --info -w 80 $ropt 10.0.0.1 5001 \
    < $OUT/m-in.bin > $OUT/m-out.bin 2> $OUT/m-rnc.txt
  t1=$(date +%s.%N)
  # If rnc failed, the echo server is still waiting for a connection.
  kill $KE 2>/dev/null; wait $KE 2>/dev/null
  if cmp -s $OUT/m-in.bin $OUT/m-out.bin; then r1=ok; else
    r1="FAIL($(stat -c %s $OUT/m-out.bin) B)"; fi
  rx1=$(grep -o -E "retrans:[0-9]+ timeouts:[0-9]+" $OUT/m-rnc.txt | head -1)
  # The kernel sends: ktest.py client -> recho -t -> back.
  sudo tcpdump -n -i tap0 -c 2 "tcp[tcpflags] & tcp-syn != 0" \
    > $OUT/m-syn.txt 2>/dev/null &
  TD=$!
  # recho prints its counters when its -w time is up.
  $B/recho -t -q -w 10 --stats $ropt > $OUT/m-recho.txt 2>&1 &
  RE=$!
  sleep 0.5
  r2=$(timeout 60 python3 ktest.py client 10.0.0.2 7 1048576 2>&1 |
    cut -d"|" -f1)
  wait $RE 2>/dev/null
  sudo kill $TD 2>/dev/null; wait $TD 2>/dev/null
  rx2=$(grep -E "tcp_retransmits|tcp_timeouts" $OUT/m-recho.txt |
    tr -s " " | tr "\n" " ")
  syn=$(sed -E "s/.*options \[([^]]*)\].*/\1/; s/nop,//g; s/TS val [0-9]+ ecr [0-9]+/TS/" \
    $OUT/m-syn.txt | tr "\n" "|")
  printf "%-22s | rnet->k: %s %.2fs %s | k->rnet: %s rnet %s\n" "$name" "$r1" \
    "$(echo "$t1 - $t0" | bc)" "$rx1" "$r2" "$rx2"
  printf "%-22s   SYN|SYN-ACK: %s\n" "" "$syn"
}

wwr() {
  name=$1 ksys=$2 rtcp=$3 nd=$4
  sudo sysctl -qw $DEF $ksys
  ropt=""; [ -n "$rtcp" ] && ropt="--tcp $rtcp"
  $B/recho -t -q -w 6 $ropt > /dev/null 2>&1 &
  RE=$!
  sleep 0.5
  r=$(timeout 30 python3 ktest.py wwr 10.0.0.2 7 200 $nd 2>&1)
  wait $RE 2>/dev/null
  printf "%-34s | %s\n" "$name" "$r"
}

for part in $PARTS; do case $part in
protocol)
  echo "== protocol rows: 1 MB each way, 1% loss and 5 ms delay each way"
  $L clear
  $L in loss 1% delay 5ms limit 10000
  $L out loss 1% delay 5ms limit 10000
  row "defaults" "" ""
  row "kernel sack=0" "net.ipv4.tcp_sack=0" ""
  row "rnet sack=off" "" "sack=off"
  row "kernel timestamps=0" "net.ipv4.tcp_timestamps=0" ""
  row "rnet timestamps=off" "" "timestamps=off"
  row "kernel window_scaling=0" "net.ipv4.tcp_window_scaling=0" ""
  row "rnet window_scale=off" "" "window_scale=off"
  row "all three off, both" "net.ipv4.tcp_sack=0 net.ipv4.tcp_timestamps=0 \
net.ipv4.tcp_window_scaling=0" "sack=off,timestamps=off,window_scale=off"
  row "kernel cc=reno" "net.ipv4.tcp_congestion_control=reno" ""
  row "kernel cc=bbr" "net.ipv4.tcp_congestion_control=bbr" ""
  row "rnet cc=reno" "" "cc=reno"
  row "rnet cc=newreno" "" "cc=newreno"
  row "rnet cc=none" "" "cc=none"
  row "rnet rto_min=200ms" "" "rto_min=200ms"
  row "rnet delayed_ack=off" "" "delayed_ack=off"
  row "rnet nagle=off" "" "nagle=off"
  $L clear
  ;;
small)
  echo "== small writes: 200 x (write 50, write 50, read 100), clean link"
  wwr "defaults" "" "" ""
  wwr "kernel TCP_NODELAY" "" "" nodelay
  wwr "rnet ack_push=off" "" "ack_push=off" ""
  wwr "rnet ack_push=off,delayed_ack=off" "" \
    "ack_push=off,delayed_ack=off" ""
  wwr "rnet ack_push=off, kernel NODELAY" "" "ack_push=off" nodelay
  ;;
apps)
  echo "== applications, clean link"
  sudo sysctl -qw $DEF
  head -c 200000 /dev/urandom > $OUT/m-nc.bin
  $B/recho -t -q -w 8 > /dev/null 2>&1 &
  RE=$!; sleep 0.5
  timeout 20 nc -N 10.0.0.2 7 < $OUT/m-nc.bin > $OUT/m-nc.out
  cmp -s $OUT/m-nc.bin $OUT/m-nc.out && r=ok || r=FAIL
  kill -INT $RE 2>/dev/null; wait $RE 2>/dev/null
  echo "nc -N to recho -t (200 kB echoed): $r $(stat -c %s $OUT/m-nc.out) B"
  timeout 20 nc -l 5003 > $OUT/m-nc2.out &
  NC=$!; sleep 0.3
  $B/rnc -w 15 10.0.0.1 5003 < $OUT/m-nc.bin 2>/dev/null
  wait $NC
  cmp -s $OUT/m-nc.bin $OUT/m-nc2.out && r=ok || r=FAIL
  echo "rnc to nc -l (200 kB): $r $(stat -c %s $OUT/m-nc2.out) B"
  $B/rhttpd --seed 1 -w 12 > $OUT/m-rhttpd.txt 2>&1 &
  RH=$!; sleep 0.5
  echo "curl -s http://10.0.0.2/1m: $(curl -s -o /dev/null \
    -w "%{http_code} %{size_download} B" http://10.0.0.2/1m)"
  echo "curl, two requests on one connection: $(curl -s -o /dev/null \
    -o /dev/null -w "%{http_code} %{num_connects} " http://10.0.0.2/ \
    http://10.0.0.2/1k)"
  wrk -t1 -c10 -d3s http://10.0.0.2/ > $OUT/m-wrk.txt
  echo "wrk: $(grep "requests in" $OUT/m-wrk.txt | tr -s " ")" \
    "$(grep -E "Non-2xx|Socket errors" $OUT/m-wrk.txt || echo "(no errors, all 2xx)")"
  h2load --h1 -n 4000 -c 10 -m 4 http://10.0.0.2/ |
    grep -E "^requests:" | sed "s/^/h2load: /"
  kill -INT $RH 2>/dev/null; wait $RH 2>/dev/null
  $B/kvring --seed 1 -w 8 > /dev/null 2>&1 &
  KV=$!; sleep 0.5
  for c in PING "SET k hello" "GET k" "INCR n" "INCR n" "DEL k"; do
    echo "redis-cli $c: $(redis-cli -h 10.0.0.2 $c)"
  done
  redis-benchmark -h 10.0.0.2 -q -n 5000 -c 10 -t set,get 2>&1 |
    tr "\r" "\n" | grep "requests per second" | sed "s/^/redis-benchmark /"
  kill -INT $KV 2>/dev/null; wait $KV 2>/dev/null
  echo "iperf3: not run (rnet has no iperf3 control protocol; rnc -t is its stand-in, chapter 11)"
  ;;
esac; done
sudo sysctl -qw $DEF

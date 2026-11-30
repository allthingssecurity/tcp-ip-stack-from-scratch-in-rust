#!/bin/sh
# Chapter 4: IPv4 and ICMP.
#  1. the kernel pings rnet, small and then 3000 bytes (fragments);
#  2. rnet pings the kernel, small and big;
#  3. checksums: netem flips bits in the kernel's frames, rnet counts;
#  4. past the link: forwarding and masquerade, ping 8.8.8.8, and TTLs
#     from 1 up (a small traceroute).
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sudo tc qdisc del dev tap0 root 2>/dev/null || true
sudo tcpdump -n -v -tt -i tap0 -w $OUT/ch04-ip.pcap 2>/dev/null &
sleep 1

echo "== the kernel's settings that matter here"
sysctl net.ipv4.ip_default_ttl net.ipv4.ipfrag_time \
  net.ipv4.icmp_echo_ignore_broadcasts net.ipv4.ip_forward
ip link show tap0 | grep -o "mtu [0-9]*" | sed 's/^/tap0 /'
echo "== 1: the kernel pings rnet"
$BIN/rping --stats -w 7 --seed 1 > $OUT/answer.txt &
RNET=$!
sleep 1
ping -c 3 -i 0.5 10.0.0.2
ping -c 2 -i 0.5 -s 3000 10.0.0.2
wait $RNET
cat $OUT/answer.txt

echo "== 2: rnet pings the kernel"
$BIN/rping -vv --seed 2 -c 2 -I 500 10.0.0.1
$BIN/rping --seed 3 -c 2 -I 500 -s 3000 10.0.0.1

echo "== 3: netem corrupt 10% on the kernel's side, 100 pings"
sudo tc qdisc add dev tap0 root netem corrupt 10%
$BIN/rping --stats -w 14 --seed 4 > $OUT/corrupt.txt &
RNET=$!
sleep 1
ping -c 100 -i 0.1 -W 1 -q 10.0.0.2 | tail -2 || true
tc -s qdisc show dev tap0 | head -2
sudo tc qdisc del dev tap0 root
wait $RNET
sed -n '/counters/,$p' $OUT/corrupt.txt

echo "== 4: past the link"
sh ./nat-up.sh
NIC=$(ip -4 route show default | awk '{print $5; exit}')
sudo tcpdump -n -v -tt -i "$NIC" -c 2 -w $OUT/ch04-nic.pcap \
  'icmp and host 8.8.8.8' 2>/dev/null &
sleep 1
$BIN/rping --seed 5 -c 3 -I 500 8.8.8.8
sleep 1
echo "-- the first request and its reply on $NIC"
tcpdump -n -v -tt -r $OUT/ch04-nic.pcap 2>/dev/null
# A small traceroute: one echo request per TTL, "N:reply" when 8.8.8.8
# answered, "N:--" when nothing came back. rping prints any ICMP error.
echo "-- rnet: rping -c 1 -t N 8.8.8.8"
$BIN/rping --seed 11 -c 1 -W 2 -t 1 8.8.8.8 | sed -n 2p
line=""
for ttl in $(seq 2 20); do
  if $BIN/rping --seed $((10 + ttl)) -c 1 -W 1 -t $ttl 8.8.8.8 |
      grep -q "bytes from"; then
    line="$line $ttl:reply"; else line="$line $ttl:--"; fi
done
echo "$line" | fold -s -w 72
echo "-- the kernel's own ping -c 1 -t N 8.8.8.8, for comparison"
line=""
for ttl in $(seq 1 20); do
  if ping -c 1 -W 1 -t $ttl 8.8.8.8 | grep -q "bytes from"; then
    line="$line $ttl:reply"; else line="$line $ttl:--"; fi
done
echo "$line" | fold -s -w 72
sh ./nat-down.sh
sleep 1
sudo pkill -INT -x tcpdump || true
sleep 1
echo "== tcpdump -n -v -tt -r ch04-ip.pcap (fragments and time exceeded)"
tcpdump -n -v -tt -r $OUT/ch04-ip.pcap \
  'ip[6:2] & 0x3fff != 0 or icmp[0] = 11' 2>/dev/null | head -40
echo "== frames tcpdump -vv flags as corrupt (header and body joined)"
tcpdump -n -vv -r $OUT/ch04-ip.pcap 2>/dev/null |
  awk '/^ / { print prev " |" $0; prev = ""; next }
       { if (prev != "") print prev; prev = $0 }' |
  grep -E "bad cksum|wrong icmp cksum" | cut -c 17- || true

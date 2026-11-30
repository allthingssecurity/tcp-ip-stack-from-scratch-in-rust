#!/bin/sh
# Chapter 5: UDP and rnet's socket API.
#  1. recho echoes the kernel's datagrams (nc), small and 3000 bytes;
#     a closed port answers with ICMP port unreachable;
#  2. rdns asks Google Cloud's resolver and 8.8.8.8 through the kernel's
#     NAT (chapter 4's nat-up.sh), and a port where nobody listens;
#  3. the same query seen on ens4, after the masquerade.
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sh ../ch04-ipv4/nat-up.sh >/dev/null
NIC=$(ip -4 route show default | awk '{print $5; exit}')
sudo tcpdump -n -tt -i tap0 -w $OUT/ch05-udp.pcap 2>/dev/null &
sudo tcpdump -n -tt -i "$NIC" -w $OUT/ch05-nic.pcap \
  'udp port 53 and host 169.254.169.254' 2>/dev/null &
sleep 1

echo "== 1: recho"
$BIN/recho -v --stats --seed 1 -w 6 > $OUT/recho.txt &
RNET=$!
sleep 1
echo "-- echo hello | nc -u -w 1 10.0.0.2 7"
echo hello | nc -u -w 1 10.0.0.2 7
echo "-- 3000 bytes"
head -c 3000 /dev/zero | tr '\0' x | nc -u -w 1 10.0.0.2 7 | wc -c
echo "-- nc -vzu: port 7, then port 9999, where nobody listens"
nc -vzu -w 1 10.0.0.2 7 2>&1
nc -vzu -w 1 10.0.0.2 9999 2>&1 || echo "nc exit status $?"
wait $RNET
cat $OUT/recho.txt

echo "== 2: rdns"
$BIN/rdns -v --seed 2 example.com
$BIN/rdns --seed 3 -t AAAA example.com
$BIN/rdns --seed 4 -s 8.8.8.8 -t MX gmail.com
$BIN/rdns --seed 5 no-such-name.invalid || echo "rdns exit status $?"
echo "-- dig, from the kernel's stack, same question"
dig +noall +answer @169.254.169.254 example.com
echo "-- nobody listens on 10.0.0.1:53"
$BIN/rdns -v --seed 6 -s 10.0.0.1 example.com || echo "rdns exit status $?"
sleep 1
sudo pkill -INT -x tcpdump || true
sleep 1
sh ../ch04-ipv4/nat-down.sh >/dev/null
echo "== 3: tcpdump -n -tt -r ch05-udp.pcap udp or icmp"
tcpdump -n -tt -r $OUT/ch05-udp.pcap 'udp or icmp' 2>/dev/null
echo "== tcpdump -n -tt -r ch05-nic.pcap (the same queries on $NIC)"
tcpdump -n -tt -r $OUT/ch05-nic.pcap 2>/dev/null

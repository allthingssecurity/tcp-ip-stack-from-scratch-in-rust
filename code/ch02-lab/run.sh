#!/bin/sh
# Chapter 2: the toolchain, the TAP device, and the first frames read
# from it. rdump attaches to tap0 and prints what the kernel sends; the
# kernel's ping makes it send something (ARP requests for 10.0.0.2, which
# nobody answers yet: rdump only reads).
set -e
cd "$(dirname "$0")"
OUT=out; mkdir -p $OUT
BIN=../rnet/target/release

echo "== toolchain"
for t in rustc cargo; do
  printf '%s -> %s\n' "$(command -v $t)" "$(readlink -f "$(command -v $t)")"
done
rustc --version; cargo --version; cargo fmt --version; cargo clippy --version

echo "== tap-up.sh"
sh ../lab/tap-up.sh
echo "== before rdump attaches"
ip link show tap0 | head -1

sudo tcpdump -n -e -tt -i tap0 -w $OUT/ch02-first.pcap 2>/dev/null &
sleep 1
$BIN/rdump -c 3 -e -x > $OUT/rdump.txt &
RDUMP=$!
sleep 1
echo "== while rdump is attached"
ip link show tap0 | head -1
echo "== ping -c 2 10.0.0.2"
ping -c 2 -W 1 10.0.0.2 || true
wait $RDUMP
sleep 1
sudo pkill -INT -x tcpdump || true
sleep 1
echo "== rdump -c 3 -e -x"
cat $OUT/rdump.txt
echo "== tcpdump -n -e -tt -r ch02-first.pcap"
tcpdump -n -e -tt -r $OUT/ch02-first.pcap 2>/dev/null

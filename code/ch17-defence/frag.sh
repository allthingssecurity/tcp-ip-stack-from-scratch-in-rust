#!/bin/sh
# Chapter 17: four first fragments that never complete fill rnet's
# reassembler (Ipv4Config::max_reassemblies, 4); a fragmented ping from
# the kernel then gets no answer until they time out (30 s). Run as the
# user (sudo inside). Output: out/frag.txt
set -e
cd "$(dirname "$0")"
mkdir -p out
sh ../lab/tap-up.sh >/dev/null
../rnet/target/release/recho -q -w 50 --stats > out/frag-rnet.txt 2>&1 &
R=$!
sleep 1
p() { ping -q -c 1 -W 2 -s 3000 10.0.0.2 | grep -E "transmitted"; }
echo "-- a 3,000-byte ping (3 fragments), nothing else going on"; p
echo "-- 4 first fragments from 10.0.0.1 that never complete, then the ping"
sudo python3 frag.py 10.0.0.1 10.0.0.2 4
p
sleep 10; echo "-- 10 s later"; p
sleep 20; echo "-- 30 s after the fragments"; p
wait $R
grep -E "frag_" out/frag-rnet.txt

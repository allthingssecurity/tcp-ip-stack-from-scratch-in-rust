#!/bin/sh
# Chapter 18: the evidence behind war stories 1, 2, 4 and 5, on rnet
# before their fixes (before/ch18-five-bugs.patch puts the bugs back
# into a scratch copy of today's rnet). The copy also gets two debugging
# hooks (dbg-rx.py: every frame delivered between two virtual times;
# dbg-rtt.py: each side's RTT estimator after every step) that the
# book's rnet does not carry.
# Usage: sh trace.sh
set -u
cd "$(dirname "$0")"
S=$HOME/ch18-scratch/trace
mkdir -p $S
rsync -a --delete --exclude target --exclude fuzz $HOME/code/rnet/ $S/
patch -s -p1 -d $S < before/ch18-five-bugs.patch
python3 dbg-rx.py $S/src/sim.rs 59300 59600
python3 dbg-rtt.py $S/src/sim/seeded.rs
(cd $S && cargo build -q --release -p rsim)
R=$S/target/release/rsim
echo "== seed 6: the FIN behind data (war story 1)"
$R --seed 6 | head -8 | cut -c1-230
echo "== seed 17 --server-waits: the window that slides (war story 2)"
DBG_RX=1 $R --seed 17 --server-waits > /tmp/ch18-t1.txt 2> /tmp/ch18-t2.txt
grep -A2 "FAIL" /tmp/ch18-t1.txt | cut -c1-200
grep "to A" /tmp/ch18-t2.txt | sed -E "s/IP 10.0.0.2.7 > 10.0.0.1.[0-9]+: //" |
  cut -c1-150 | tail -6
echo "== seed 14101: one segment, again and again (war story 4)"
$R --seed 14101 --dump > /tmp/ch18-t1.txt 2> /dev/null
grep -A1 "FAIL" /tmp/ch18-t1.txt | cut -c1-200
grep -c "seq 973427267:973427279" /tmp/ch18-t1.txt | sed "s/$/ copies of seq 973427267:973427279 so far/"
grep "seq 973427267:973427279" /tmp/ch18-t1.txt | tail -1 | cut -c1-230
echo "== seed 14678: each lost ACK lengthens the RTO (war story 5)"
DBG_RTT=1 $R --seed 14678 > /tmp/ch18-t1.txt 2> /tmp/ch18-t2.txt
grep -A1 "FAIL" /tmp/ch18-t1.txt | cut -c1-200
grep -E "^(1.680000|2.740000|9.980000|78.548731) A srtt" /tmp/ch18-t2.txt |
  awk '{print $1, $3, $4, $5, $6, $7, $8}' | uniq
$R --seed 14678 --dump 2>/dev/null | grep -E "^(1\.68|1\.71|2\.68|2\.71|2\.74)" | cut -c1-200

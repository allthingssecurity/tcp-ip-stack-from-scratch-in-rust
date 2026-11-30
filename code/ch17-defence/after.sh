#!/bin/sh
# Chapter 17: everything after the campaign, in one locked run (the Mac
# end of the lab is slow today), each part into out/after/NAME.txt:
#   crashes   crash-report.sh: one shrunk input per bug, replayed
#   verify    verify-fixes.sh: the bugs again on the fixed rnet, 300 s
#   soak      2 million frames on one stack, fixed rnet, normal and hostile
#   arp-group, icmp-zero: what Linux does with the same packets
#   check     rnet's check.sh; then chapters 2 to 5's run.sh
#   fuzz      fuzz.sh, the reader's script, with its default budget
cd "$(dirname "$0")"
A=out/after
mkdir -p $A
sh crash-report.sh out > $A/crashes.txt 2>&1
sh verify-fixes.sh out 300 > $A/verify.txt 2>&1
R=../rnet/fuzz/target/inline/release/rfuzz
{ $R soak --n 2000000 --seed 3 --crashes out/soak-crashes
  $R soak --n 2000000 --seed 3 --hostile --crashes out/soak-crashes; } \
  > $A/soak.txt 2>&1
sh arp-group.sh > $A/arp-group.txt 2>&1
sh icmp-zero.sh > $A/icmp-zero.txt 2>&1
(cd ../rnet && ./check.sh) > $A/check.txt 2>&1
echo "check.sh exit $?" >> $A/check.txt
for c in ch02-lab ch03-ethernet ch04-ipv4 ch05-udp; do
  echo "== $c/run.sh"
  sh ../$c/run.sh > $A/run-$c.txt 2>&1
  echo "exit $?"
done > $A/runs.txt 2>&1
sh fuzz.sh > $A/fuzz.txt 2>&1
echo "after done"

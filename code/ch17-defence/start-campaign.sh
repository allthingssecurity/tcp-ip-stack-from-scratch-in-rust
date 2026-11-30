#!/bin/sh
# Starts the comparison in the background, holding the VM's lock until
# both lanes finish. Lane 0 (CPU 0): the seven parsers, 60 s per run,
# then frag, 180 s per run; lane 1 (CPU 1): stack, 600 s per run. Three
# runs of each route: about 90 minutes; then extra.sh. The binaries
# come from snapshot.sh (~/ch17-bin), so a rebuild cannot change them.
# Follow it with: tail -f ~/code/ch17-defence/out/campaign.log
cd "$(dirname "$0")"
mkdir -p out
export RF=$HOME/ch17-bin/rfuzz-inline LF=$HOME/ch17-bin/rnet-libfuzzer
nohup flock "$HOME/.vm.lock" sh -c '
  { sh campaign.sh out/lane0 0 60 3 eth arp ipv4 icmp udp tcp trace;
    sh campaign.sh out/lane1 0 180 3 frag; } &
  sh campaign.sh out/lane2 1 600 3 stack &
  wait
  sh extra.sh out/extra 1 > out/extra.txt 2>&1
  python3 summarize.py out/lane0 out/lane1 out/lane2 > out/summary.txt
  echo campaign done' > out/campaign.log 2>&1 &
echo started

#!/bin/sh
# Every chapter's run.sh, one after the other, against the rnet in
# ~/code/rnet (built first). Each chapter's output goes to
# ~/rerun/chNN.txt with its exit status and how long it took, so it can
# be compared with what the chapter quotes. Chapters 6, 8, 9 and 10 tell
# the reader to run their script with sudo; the others run as yourself.
# Usage: sh rerun-all.sh [chNN-dir ...]   (default: chapters 2 to 13)
cd "$(dirname "$0")/.."
CODE=$(pwd)
R=$HOME/rerun; mkdir -p $R
DIRS=${*:-ch02-lab ch03-ethernet ch04-ipv4 ch05-udp ch06-handshake ch07-seq
ch08-retransmit ch09-window ch10-close ch11-congestion ch12-sack ch13-async}
(cd rnet && cargo build --release -q) || exit 1
for d in $DIRS; do
  n=${d%%-*}
  case $n in ch06|ch08|ch09|ch10) how="sudo ./run.sh" ;; *) how="./run.sh" ;; esac
  echo "== $d: $how, from $(date -u +%H:%M:%S)"
  t0=$(date +%s)
  (cd $CODE/$d && $how) > $R/$n.txt 2>&1
  st=$?
  echo "== $d: exit $st after $(( $(date +%s) - t0 )) s" | tee -a $R/$n.txt
  # Leave the link as tap-up.sh makes it for the next chapter.
  sudo tc qdisc del dev tap0 root 2>/dev/null || true
  sudo tc qdisc del dev tap0 ingress 2>/dev/null || true
  sudo ip link del ifb0 2>/dev/null || true
  sudo nft delete table ip lossy 2>/dev/null || true
  sudo pkill -INT -x tcpdump 2>/dev/null || true
done
echo "== all done $(date -u +%H:%M:%S)"

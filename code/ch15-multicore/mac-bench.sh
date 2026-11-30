#!/bin/sh
# Chapter 15 scaling benchmark, driven from your own machine with the lab
# scripts. For each queue count N: set the server's NIC to N queues
# (nic-setup.sh), then for each round each server in turn
# (bench-server.sh) while the client VM loads it (bench-http.sh).
# Files: results/raw/ch15-KIND-N-MODE-ROUND-{server,client}.txt and
# ch15-nic-setup-N.txt; summarize.py reads them. KIND=http (default):
# wrk, one request at a time; KIND=h2: h2load, 16 pipelined per
# connection (bench-h2.sh), which costs the client far less.
# Usage: sh mac-bench.sh SERVER-VM CLIENT-VM ALIAS VM-IP ROUNDS "NS" MODE...
#   e.g. sh mac-bench.sh tcp-c3 tcp-load 10.128.0.60 10.128.0.59 3 \
#          "1 2 4" rnet nginx recho
#   TAG=final names the files ch15-final-KIND-... (summarize.py --tag).
set -e
S=$1; C=$2; ALIAS=$3; VMIP=$4; ROUNDS=$5; NS=$6; shift 6
cd "$(dirname "$0")/../lab"
R=../../results/raw
P=ch15-${TAG:+$TAG-}
SECS=${SECS:-30}
for n in $NS; do
  # The queue change resets the NIC: nohup, then wait for its last line.
  ./on.sh "$S" "cd ~/code/ch15-multicore && mkdir -p out &&
    sudo nohup sh nic-setup.sh $n > out/nic-$n.txt 2>&1 &" >/dev/null 2>&1
  until ./on.sh "$S" "grep -q 'receive queue' ~/code/ch15-multicore/out/nic-$n.txt" \
    >/dev/null 2>&1; do sleep 3; done
  ./record.sh "$S" "$R/${P}nic-setup-$n.txt" \
    "cat ~/code/ch15-multicore/out/nic-$n.txt" >/dev/null
  for r in $(seq "${FIRST:-1}" "$ROUNDS"); do
    for m in "$@"; do
      K=${KIND:-http}
      B=bench-http.sh; [ "$K" = h2 ] && B=bench-h2.sh
      LOAD="sh $B http://$ALIAS 10 ${CONNS:-400}"
      case $m in
      nginx) LOAD="sh $B http://$VMIP:8080 10 ${CONNS:-400}" ;;
      recho) LOAD="sh udp-load.sh $ALIAS 10 ${FLOWS:-64}" ;;
      esac
      echo "N=$n round $r: $m ($LOAD)"
      ./record.sh "$S" "$R/$P$K-$n-$m-$r-server.txt" \
        "cd ~/code/ch15-multicore && sudo sh bench-server.sh $m $n $SECS 2>&1" \
        >/dev/null 2>&1 &
      sleep 6
      ./record.sh "$C" "$R/$P$K-$n-$m-$r-client.txt" \
        "cd ~/code/ch15-multicore && $LOAD 2>&1" \
        >/dev/null
      wait
    done
  done
done

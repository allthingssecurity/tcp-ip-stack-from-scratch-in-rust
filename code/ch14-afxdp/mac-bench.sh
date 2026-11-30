#!/bin/sh
# Chapter 14 HTTP benchmark, driven from your own machine with the lab
# scripts: for each round, each server mode in turn on SERVER-VM
# (bench-server.sh) while CLIENT-VM loads it (bench-http.sh). Rounds
# interleave the modes, so a slow minute of the network hits all of
# them. Files: results/raw/ch14-http-TAG-MODE-ROUND-{server,client}.txt;
# summarize.py reads them.
# Usage: sh mac-bench.sh TAG SERVER-VM CLIENT-VM ALIAS VM-IP ROUNDS MODE...
#   FIRST=N starts at round N.
#   e.g. sh mac-bench.sh n2 tcp-n2 tcp3 10.128.0.49 10.128.0.48 3 \
#          zc copy tap nginx kernel
set -e
TAG=$1; S=$2; C=$3; ALIAS=$4; VMIP=$5; ROUNDS=$6; shift 6
cd "$(dirname "$0")/../lab"
R=../../results/raw
SECS=${SECS:-55}
for r in $(seq "${FIRST:-1}" "$ROUNDS"); do
  for m in "$@"; do
    case $m in
    zc|copy|tap) URL=http://$ALIAS ;;
    nginx) URL=http://$VMIP:8080 ;;
    kernel) URL=http://$VMIP:8081 ;;
    esac
    echo "round $r: $m ($URL)"
    ./record.sh "$S" "$R/ch14-http-$TAG-$m-$r-server.txt" \
      "cd ~/code/ch14-afxdp && sudo sh bench-server.sh $m $SECS 2>&1" \
      >/dev/null 2>&1 &
    sleep 5
    ./record.sh "$C" "$R/ch14-http-$TAG-$m-$r-client.txt" \
      "cd ~/code/ch14-afxdp && sh bench-http.sh $URL 2>&1" >/dev/null
    wait
  done
done

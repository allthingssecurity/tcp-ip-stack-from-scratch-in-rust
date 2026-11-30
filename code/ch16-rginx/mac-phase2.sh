#!/bin/sh
# Chapter 16's measuring runs, from your own machine: for each queue
# count N, the server's NIC gets N queues (chapter 15's nic-setup.sh, which
# also readies gve for XDP), then mac-bench.sh runs ROUNDS rounds of the
# modes against the client VM: nginx with N workers and rginx with N
# lanes, and at N=1 also rginx on TAP. Files ch16-bench-c3-N-MODE-ROUND-*.
# The client runs kvring-k (rginx's /kv/ upstream) and wrk, wrk2, h2load.
# TAG=final names the files ch16-bench-final-N-... instead of c3-N.
# Usage: sh mac-phase2.sh SERVER-VM CLIENT-VM ALIAS VM-IP CLIENT-IP ROUNDS
#        "NS" LOAD...
#   e.g. sh mac-phase2.sh tcp-c3 tcp-load 10.128.0.53 10.128.0.51 \
#          10.128.0.52 3 "1 2 4" c1 small 16k pipe rate=50000 churn kv
set -e
S=$1; C=$2; ALIAS=$3; VMIP=$4; CIP=$5; ROUNDS=$6; NS=$7; shift 7
D=$(cd "$(dirname "$0")" && pwd)
cd "$D/../lab"
R=../../results/raw
for n in $NS; do
  ./on.sh "$S" "cd ~/code/ch15-multicore && mkdir -p out &&
    sudo nohup sh nic-setup.sh $n > out/nic-$n.txt 2>&1 &" >/dev/null 2>&1
  F='~/code/ch15-multicore/out/nic-'$n.txt
  until ./on.sh "$S" "grep -q 'receive queue' $F" >/dev/null 2>&1; do
    sleep 3
  done
  ./record.sh "$S" "$R/ch16-${TAG:+$TAG-}nic-setup-$n.txt" \
    "cat ~/code/ch15-multicore/out/nic-$n.txt" >/dev/null
  MODES="nginx rginx-xsk"
  [ "$n" = 1 ] && MODES="$MODES rginx-tap"
  # kv is rginx's alone (nginx has no RESP module): its own runs after.
  LOADS=$(echo "$@" | tr ' ' '\n' | grep -v "^kv$" | tr '\n' ' ')
  E="QUEUES=$n VMIP=$VMIP ALIAS=$ALIAS KV=none UPSTREAM=$CIP:6379"
  # shellcheck disable=SC2086
  env $E sh "$D/mac-bench.sh" "${TAG:-c3}-$n" "$S" "$C" "$ROUNDS" \
    $MODES -- $LOADS
  if echo " $* " | grep -q " kv "; then
    # shellcheck disable=SC2086
    env $E sh "$D/mac-bench.sh" "${TAG:-c3}kv-$n" "$S" "$C" "$ROUNDS" \
      $(echo $MODES | sed 's/nginx//') -- kv
  fi
done

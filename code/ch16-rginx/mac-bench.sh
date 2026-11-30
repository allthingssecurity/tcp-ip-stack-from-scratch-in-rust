#!/bin/sh
# Chapter 16 benchmark, driven from your own machine with the lab scripts.
# For each round, each server mode in turn; rounds interleave the modes,
# so a slow minute of the network or the VM hits all of them. Files:
# results/raw/ch16-bench-TAG-MODE-ROUND.txt (one VM) or
# ch16-bench-TAG-MODE-ROUND-{server,client}.txt (two); summarize.py
# reads both.
# Usage: sh mac-bench.sh TAG SERVER-VM CLIENT-VM ROUNDS MODE... -- LOAD...
#   SERVER-VM = CLIENT-VM: dryrun.sh on that VM (nginx, rginx-tap).
#   Two VMs: nginx at http://$VMIP:8080, rginx at http://$ALIAS (rginx-tap
#   routes the alias to tap0 on the server, rginx-xsk owns it on AF_XDP).
# Environment: SECS (10 s per load), VMIP, ALIAS, WORKERS, CPUS (server),
#   THREADS, CONNS (client), FIRST=N (start at round N), EXTRA (seconds
#   more for the server, when the client starts late).
#   e.g. VMIP=10.128.0.60 ALIAS=10.128.0.61 WORKERS=4 CPUS=0,1,2,3 \
#        THREADS=16 CONNS=400 sh mac-bench.sh n2 tcp-n2 tcp-c 3 \
#        nginx rginx-xsk -- c1 small 16k 1m churn pipe rate=100000
set -e
TAG=$1; S=$2; C=$3; ROUNDS=$4; shift 4
MODES=""
while [ $# -gt 0 ] && [ "$1" != -- ]; do MODES="$MODES $1"; shift; done
shift || true
LOADS="$*"
SECS=${SECS:-10}
N=$(echo $LOADS | wc -w)
cd "$(dirname "$0")/../lab"
R=../../results/raw
# One line: it becomes the start of a command on the server.
SENV="WORKERS=${WORKERS:-1} CPUS=${CPUS:-1} ALIAS=${ALIAS:-} KV=${KV:-k}"
SENV="$SENV QUEUES=${QUEUES:-} UPSTREAM=${UPSTREAM:-10.0.0.1:6379}"
CENV="THREADS=${THREADS:-2} CONNS=${CONNS:-50}"
for r in $(seq "${FIRST:-1}" "$ROUNDS"); do
  for m in $MODES; do
    echo "round $r: $m"
    if [ "$S" = "$C" ]; then
      DRY="sh ~/code/ch16-rginx/dryrun.sh $m $SECS $LOADS"
      ./record.sh "$S" "$R/ch16-bench-$TAG-$m-$r.txt" \
        "flock -o ~/.vm.lock $DRY 2>&1" >/dev/null
      continue
    fi
    case $m in
    nginx) URL=http://$VMIP:8080 ;;
    *) URL=http://$ALIAS ;;
    esac
    # The server outlasts the client: rate loads run RSECS (wrk2).
    RATES=$(echo $LOADS | tr ' ' '\n' | grep -c "^rate" || true)
    T=$((N * (SECS + 5) + RATES * (${RSECS:-30} - SECS) + 30 + ${EXTRA:-0}))
    ./record.sh "$S" "$R/ch16-bench-$TAG-$m-$r-server.txt" \
      "cd ~/code/ch16-rginx && $SENV sh bench-server.sh $m $T 2>&1" \
      >/dev/null 2>&1 &
    sleep 8
    ./record.sh "$C" "$R/ch16-bench-$TAG-$m-$r-client.txt" \
      "cd ~/code/ch16-rginx && $CENV sh bench-client.sh $URL $SECS \
$LOADS 2>&1" \
      >/dev/null
    wait
  done
done
python3 ../ch16-rginx/summarize.py "$TAG" $MODES

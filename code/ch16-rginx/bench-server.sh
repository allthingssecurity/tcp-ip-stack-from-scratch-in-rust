#!/bin/sh
# Chapter 16 benchmark, server side: one server for SECS seconds while
# stat-log.sh samples every CPU of the VM, so that summarize.py can turn
# the busy time into CPU per request (the NIC's interrupts, the kernel's
# TCP and the server process all counted).
#   nginx      nginx on the kernel's stack (nginx.conf), WORKERS workers
#              pinned to CPUS, files from www/ through sendfile(2)
#   rginx-tap  rginx on rnet on tap0; with ALIAS set (phase 2) the alias
#              is routed to tap0 and the kernel forwards (ch14 tap-fwd.sh)
#   rginx-xsk  rginx on rnet on AF_XDP, zero-copy: with QUEUES=N one lane
#              (thread, stack, socket) per queue on the CPU of the queue's
#              interrupt (chapter 15's server.sh); without, queue 0 (ch14
#              server.sh); XSK_CMD replaces the command
# rginx's /kv/ goes to UPSTREAM (default 10.0.0.1:6379, kvring-k started
# here on the kernel's side of tap0; KV=none starts nothing).
# Environment: QUEUES (N queues: nginx gets N workers and rginx N lanes,
#   on the CPUs of the queues' interrupts), WORKERS (1), CPUS (1),
#   LISTEN (nginx: 8080), NETNS (run nginx in this network namespace, as
#   chapter 13's netns.sh sets up), ALIAS, UPSTREAM, KV.
# Usage: sh bench-server.sh MODE SECS
set -e
cd "$(dirname "$0")"
MODE=${1:?usage: bench-server.sh MODE SECS}; SECS=${2:-60}
BIN=$PWD/../rnet/target/release
WORKERS=${WORKERS:-1}; CPUS=${CPUS:-1}; LISTEN=${LISTEN:-8080}
if [ -n "$QUEUES" ]; then
  WORKERS=$QUEUES
  CPUS=$(sh ../ch15-multicore/queue-cpus.sh "$QUEUES")
fi
UPSTREAM=${UPSTREAM:-10.0.0.1:6379}
mkdir -p out
[ -d www ] || sh mkwww.sh www >/dev/null
sh stat-log.sh "$SECS" > out/stat-server.txt &
S=$!
echo "== $MODE, $(date -u +%FT%TZ), $SECS s, CPUs $CPUS, $(nproc) online"
FIRST=$(echo "$CPUS" | cut -d, -f1)
kv_up() {
  [ "${KV:-k}" = none ] && return 0
  pkill -x kvring-k 2>/dev/null || true
  taskset -c "$FIRST" $BIN/kvring-k "$UPSTREAM" > out/kvring-k.txt 2>&1 &
  sleep 0.3
  redis-cli -h "${UPSTREAM%:*}" -p "${UPSTREAM#*:}" \
    SET k1 "hello, world" >/dev/null
}
RGINX="rginx -c $PWD/rginx-bench.conf --root $PWD/www --stats -w $SECS \
--max-sockets 65536 --kv $UPSTREAM --pool 8 --tcp delayed_ack=40ms"
case $MODE in
nginx)
  # worker_cpu_affinity: one bit mask per worker, CPUs taken in turn.
  AFF=""
  i=0
  while [ $i -lt "$WORKERS" ]; do
    n=$(($(echo "$CPUS" | tr , '\n' | wc -l)))
    c=$(echo "$CPUS" | cut -d, -f$((i % n + 1)))
    AFF="$AFF 1$(printf "%${c}s" | tr ' ' 0)"
    i=$((i + 1))
  done
  sed -e "s#@WORKERS@#$WORKERS#" -e "s#@AFFINITY@#$AFF#" \
    -e "s#@LISTEN@#$LISTEN#" -e "s#@ROOT@#$PWD/www#" nginx.conf > out/nginx.conf
  if [ -n "$NETNS" ]; then
    sh ../ch13-async/netns.sh exec nginx -c "$PWD/out/nginx.conf"
  else
    nginx -c "$PWD/out/nginx.conf"
  fi
  grep -E "^worker_(processes|cpu_affinity)|listen " out/nginx.conf
  sleep "$SECS"
  kill "$(cat /tmp/ch16-nginx.pid)"
  sleep 0.5 ;;
rginx-tap)
  if [ -n "$ALIAS" ]; then
    sh ../ch14-afxdp/tap-fwd.sh up
    . ../ch14-afxdp/lab-env.sh
    NET="--dev tap0 --ip $ALIAS --prefix 32 --gw 10.0.0.1 \
--gw-mac 02:00:00:00:00:01 --mtu $MTU"
  else
    sh ../lab/tap-up.sh >/dev/null
    NET="--dev tap0"
  fi
  kv_up
  # shellcheck disable=SC2086
  taskset -c "$FIRST" $BIN/$RGINX $NET
  [ -z "$ALIAS" ] || sh ../ch14-afxdp/tap-fwd.sh down ;;
rginx-xsk)
  kv_up
  if [ -n "$XSK_CMD" ]; then
    sh -c "$XSK_CMD"
  elif [ -n "$QUEUES" ]; then
    # shellcheck disable=SC2086
    sudo sh ../ch15-multicore/server.sh zc "$QUEUES" $RGINX
  else
    # shellcheck disable=SC2086
    sudo PIN="$FIRST" sh ../ch14-afxdp/server.sh zc $RGINX
  fi ;;
*) echo "unknown mode $MODE"; exit 2 ;;
esac
pkill -x kvring-k 2>/dev/null || true
wait $S
echo "== /proc/stat samples"
cat out/stat-server.txt

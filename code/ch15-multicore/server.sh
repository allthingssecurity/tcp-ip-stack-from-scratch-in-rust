#!/bin/sh
# Chapter 15, the server side: an rnet program on N queues of the NIC,
# one thread and one stack per queue, each pinned to the CPU that
# services its queue's interrupt. Loads the XDP program, runs the
# program, prints the XDP program's counters and detaches it.
# Usage: sudo sh server.sh zc|copy N APP [APP-OPTIONS]
#   e.g. sudo sh server.sh zc 4 rhttpd --stats -w 30
set -e
cd "$(dirname "$0")"
. ./lab-env.sh
MODE=${1:?usage: server.sh zc|copy N APP [OPTIONS]}; N=${2:?N}
APP=${3:?app}; shift 3
BIN=${BIN:-../rnet/target/release}   # BIN=dir runs another build
XDP=../rnet/xdp/loader/target/release/rnet-xdp
[ -n "$ALIAS" ] || { echo "no alias IP: code/lab/alias-ip.sh NAME add"; exit 1; }
CPUS=$(sh queue-cpus.sh "$N")
$XDP attach "$IF" "$ALIAS" "$XDPMODE"
trap '$XDP status "$IF"; $XDP detach "$IF"' EXIT
echo "== $APP on queues 0-$((N - 1)), CPUs $CPUS"
$BIN/$APP --dev "xsk:$IF:0-$((N - 1)):$MODE" --cpus "$CPUS" $RNET_NET "$@"

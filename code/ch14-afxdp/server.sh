#!/bin/sh
# Chapter 14, the server side: an rnet program owns the alias IP on the
# VM's NIC through AF_XDP. Loads the XDP program (rnet-xdp attach), runs
# the program, prints the XDP program's counters and takes it off again.
# Usage: sudo sh server.sh zc|copy APP [APP-OPTIONS]   (APP rping, recho)
#   e.g. sudo sh server.sh zc rping -v --stats -w 20
#   PIN=1 runs the program on CPU 1 (taskset).
set -e
cd "$(dirname "$0")"
. ./lab-env.sh
MODE=${1:?usage: server.sh zc|copy APP [OPTIONS]}; APP=${2:?app}; shift 2
BIN=../rnet/target/release
XDP=../rnet/xdp/loader/target/release/rnet-xdp
[ -n "$ALIAS" ] || { echo "no alias IP: code/lab/alias-ip.sh NAME add"; exit 1; }
$XDP attach "$IF" "$ALIAS" "$XDPMODE"
trap '$XDP status "$IF"; $XDP detach "$IF"' EXIT
${PIN:+taskset -c $PIN} $BIN/$APP --dev "xsk:$IF:0:$MODE" $RNET_NET "$@"

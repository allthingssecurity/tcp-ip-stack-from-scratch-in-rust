#!/bin/sh
# Chapter 15: rnet as a client on N queues. Each queue's stack opens
# COUNT connections to SERVER:PORT (kvring-k on another VM: a Redis PING
# and its +PONG), with source ports chosen by the NIC's RSS hash (on) or
# any free port (off). rconn says, for every connection, which queue its
# replies were hashed to and whether it got an answer.
# Usage: sudo sh rconn-out.sh N on|off SERVER PORT [COUNT] [RCONN-OPTIONS]
cd "$(dirname "$0")"
N=${1:?usage: rconn-out.sh N on|off SERVER PORT [COUNT]}; RSS=${2:?on|off}
S=${3:?server}; P=${4:?port}; COUNT=${5:-100}
shift 4; [ $# -gt 0 ] && shift
sh server.sh zc "$N" rconn --rss-ports "$RSS" -n "$COUNT" -k 10 --delay 3000 "$@" "$S" "$P"

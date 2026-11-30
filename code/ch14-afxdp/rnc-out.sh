#!/bin/sh
# Chapter 14: rnet as a TCP client through AF_XDP. rnc on the alias IP
# connects to a web server on another VM; the SYN goes to the gateway's
# MAC like every frame rnet sends, and the answer, addressed to the
# alias, is steered to rnet's socket by the XDP program.
# Usage: sudo sh rnc-out.sh zc|copy SERVER PORT
cd "$(dirname "$0")"
MODE=${1:?usage: rnc-out.sh zc|copy SERVER PORT}
S=${2:?server}; P=${3:?port}
sh server.sh "$MODE" rnc -v --stats -w 5 --info \
  -e "GET / HTTP/1.0\r\nHost: $S\r\n\r\n" "$S" "$P"

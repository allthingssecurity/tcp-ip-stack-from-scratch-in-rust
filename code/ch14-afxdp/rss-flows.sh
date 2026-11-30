#!/bin/sh
# Chapter 15 probe, client side: FLOWS UDP flows (PER-FLOW datagrams from
# each of FLOWS source ports) to a closed port of the server, so each
# flow lands on whatever receive queue the NIC's hash picks.
# Usage: sh rss-flows.sh SERVER [FLOWS] [PER-FLOW]
T=${1:?usage: rss-flows.sh SERVER [FLOWS] [PER-FLOW]}
python3 - "$T" "${2:-64}" "${3:-100}" <<'PY'
import socket, sys
t, flows, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
for i in range(flows):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", 40001 + i))
    for _ in range(n):
        s.sendto(b"x", (t, 9))
    s.close()
print(f"sent {flows} flows x {n} datagrams to {t}:9")
PY

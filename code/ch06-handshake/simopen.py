#!/usr/bin/env python3
"""The kernel's half of a simultaneous open: bind a port, connect to rnet
from it, and exchange a line. Usage: simopen.py LOCAL_PORT HOST PORT"""
import socket
import sys
import time

lport, host, port = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.0.0.1", lport))
t = time.time()
s.connect((host, port))
print(f"kernel: connected in {(time.time() - t) * 1000:.1f} ms")
s.sendall(b"hello from the kernel\n")
got = b""
while True:
    d = s.recv(100)
    if not d:
        break
    got += d
if len(got) <= 64:
    print(f"kernel: read {got!r}, then EOF")
else:
    print(f"kernel: read {len(got)} bytes, then EOF")
s.close()

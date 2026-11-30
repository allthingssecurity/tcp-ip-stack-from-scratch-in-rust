#!/usr/bin/env python3
"""An echo server on the kernel's stack with a given backlog.

  ksrv.py PORT BACKLOG SECS

listen(BACKLOG) on PORT, accept and echo until SECS seconds have passed,
then print how many connections it accepted.
"""
import selectors
import socket
import sys
import time

port, backlog, secs = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
ls = socket.socket()
ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ls.bind(("0.0.0.0", port))
ls.listen(backlog)
ls.setblocking(False)
sel = selectors.DefaultSelector()
sel.register(ls, selectors.EVENT_READ)
end = time.monotonic() + secs
accepted = 0
while time.monotonic() < end:
    for key, _ in sel.select(timeout=0.2):
        if key.fileobj is ls:
            try:
                c, _ = ls.accept()
            except BlockingIOError:
                continue
            accepted += 1
            c.setblocking(False)
            sel.register(c, selectors.EVENT_READ)
        else:
            c = key.fileobj
            try:
                d = c.recv(65536)
            except (BlockingIOError, ConnectionResetError):
                d = b""
            if d:
                c.sendall(d)
            else:
                sel.unregister(c)
                c.close()
print(f"ksrv: accepted {accepted} connections")

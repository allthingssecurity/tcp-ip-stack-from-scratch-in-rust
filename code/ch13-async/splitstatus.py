#!/usr/bin/env python3
"""A one-connection-at-a-time HTTP/1.1 server on the kernel's loopback
that sends each response's status line in two pieces, 20 ms apart, cut
at CUT bytes ("HTTP/1.1 200 O" | "K..." with the default 14). For
h2load's status counter, which counts once per piece of the reason
phrase. Usage: splitstatus.py PORT [CUT]"""
import socket, sys, time

port = int(sys.argv[1])
cut = int(sys.argv[2]) if len(sys.argv) > 2 else 14
RESP = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", port))
srv.listen(8)
while True:
    c, _ = srv.accept()
    c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    buf = b""
    while True:
        data = c.recv(65536)
        if not data:
            break
        buf += data
        while b"\r\n\r\n" in buf:
            buf = buf[buf.index(b"\r\n\r\n") + 4:]
            c.sendall(RESP[:cut])
            time.sleep(0.02)
            c.sendall(RESP[cut:])
    c.close()

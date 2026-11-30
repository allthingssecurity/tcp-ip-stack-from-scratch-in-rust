#!/usr/bin/env python3
"""Pipelines N GET requests on each of C connections, DEPTH in flight,
and parses every response strictly (status line, headers, Content-Length,
body). Says how many responses each connection got and whether a single
byte was left over: a check of the byte stream itself. It also counts
the reads that ended inside a status line (the rest of the line came
with a later read). Usage: pipecheck.py HOST [N] [C] [DEPTH]"""
import socket, sys

host = sys.argv[1]
n = int(sys.argv[2]) if len(sys.argv) > 2 else 2000
conns = int(sys.argv[3]) if len(sys.argv) > 3 else 10
depth = int(sys.argv[4]) if len(sys.argv) > 4 else 16
REQ = b"GET / HTTP/1.1\r\nHost: %s\r\n\r\n" % host.encode()

def one():
    s = socket.create_connection((host, 80))
    sent = got = split = 0
    buf = b""
    while got < n:
        while sent < n and sent - got < depth:
            s.sendall(REQ)
            sent += 1
        data = s.recv(65536)
        if not data:
            raise SystemExit("connection closed early")
        buf += data
        while True:
            end = buf.find(b"\r\n\r\n")
            if end < 0:
                break
            head = buf[:end].decode()
            lines = head.split("\r\n")
            assert lines[0] == "HTTP/1.1 200 OK", lines[0]
            hdr = dict(l.split(": ", 1) for l in lines[1:])
            length = int(hdr["Content-Length"])
            if len(buf) < end + 4 + length:
                break
            body = buf[end + 4:end + 4 + length]
            assert body == b"hello, world\n", body
            buf = buf[end + 4 + length:]
            got += 1
        # This read ended inside a status line: the rest comes later.
        if buf and b"\r\n" not in buf:
            split += 1
    s.settimeout(0.3)
    try:
        extra = s.recv(65536)
    except socket.timeout:
        extra = b""
    s.close()
    return got, len(buf) + len(extra), split

total = 0
splits = 0
for i in range(conns):
    got, extra, split = one()
    total += got
    splits += split
    assert extra == 0, f"{extra} bytes after the last response"
print(f"{conns} connections x {n} requests, {depth} in flight: "
      f"{total} responses parsed, 0 bytes left over, "
      f"{splits} reads ended inside a status line")

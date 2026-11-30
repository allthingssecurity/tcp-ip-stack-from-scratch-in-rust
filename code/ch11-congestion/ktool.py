#!/usr/bin/env python3
"""The kernel's end of chapter 11's and 12's throughput runs.

  ktool.py sink PORT            accept one connection, read to EOF, print
                                bytes, seconds (first byte to EOF), Mbit/s
  ktool.py send HOST PORT SECS CC
                                connect with congestion control CC (reno,
                                cubic, bbr: TCP_CONGESTION), send for SECS
                                seconds, print bytes and the kernel's view of
                                the connection (ss -tin) before closing
  ktool.py cat PORT             accept one connection and print what
                                arrived as runs of one byte: "A*100 B*100"
"""
import socket
import subprocess
import sys
import time


def sink(port):
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(1)
    print(f"sink: listening on {port}", flush=True)
    c, peer = ls.accept()
    n, first = 0, None
    while True:
        b = c.recv(1 << 20)
        if not b:
            break
        if first is None:
            first = time.monotonic()
        n += len(b)
    secs = time.monotonic() - (first or time.monotonic())
    mbit = n * 8 / secs / 1e6 if secs > 0 else 0.0
    print(f"sink: {peer[0]}:{peer[1]} {n} bytes in {secs:.3f} s "
          f"= {mbit:.1f} Mbit/s", flush=True)
    c.close()


def runs(data):
    out, i = [], 0
    while i < len(data):
        j = i
        while j < len(data) and data[j] == data[i]:
            j += 1
        out.append(f"{chr(data[i])}*{j - i}")
        i = j
    return " ".join(out)


def cat(port):
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(1)
    c, _ = ls.accept()
    data = b""
    while True:
        b = c.recv(65536)
        if not b:
            break
        data += b
    print(f"cat: {len(data)} bytes: {runs(data)}", flush=True)
    c.close()


def send(host, port, secs, cc):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, cc.encode())
    s.connect((host, port))
    got = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_CONGESTION, 16)
    lport = s.getsockname()[1]
    buf = b"k" * 65536
    end = time.monotonic() + secs
    n = 0
    while time.monotonic() < end:
        n += s.send(buf)
    info = subprocess.run(["ss", "-tin", f"sport = :{lport}"],
                          capture_output=True, text=True).stdout
    name = got.rstrip(b"\0").decode()
    print(f"send: {name} {n} bytes in {secs} s", flush=True)
    print(info.rstrip(), flush=True)
    s.shutdown(socket.SHUT_WR)
    while s.recv(65536):
        pass
    s.close()


def main():
    a = sys.argv[1:]
    if a[:1] == ["sink"] and len(a) == 2:
        sink(int(a[1]))
    elif a[:1] == ["cat"] and len(a) == 2:
        cat(int(a[1]))
    elif a[:1] == ["runs"] and len(a) == 1:
        print(runs(sys.stdin.buffer.read().strip()))
    elif a[:1] == ["send"] and len(a) == 5:
        send(a[1], int(a[2]), float(a[3]), a[4])
    else:
        sys.exit(__doc__)


main()

#!/usr/bin/env python3
"""The kernel's end of chapter 18's interop matrix (std library only).

  ktest.py echo PORT                 accept one connection, echo everything
                                     back until EOF, then close
  ktest.py client HOST PORT BYTES [nodelay]
                                     send BYTES of a pattern while reading
                                     the echo; compare; print the result and
                                     the kernel's view of the connection
  ktest.py wwr HOST PORT N [nodelay] N times: write 50, write 50, read 100;
                                     print the median and largest round trip
"""
import hashlib
import socket
import statistics
import subprocess
import sys
import threading
import time


def pattern(n):
    # Not periodic at any small stride, so a misplaced segment shows.
    h = hashlib.sha256(b"ch18").digest()
    out = bytearray()
    i = 0
    while len(out) < n:
        out += hashlib.sha256(h + i.to_bytes(8, "big")).digest()
        i += 1
    return bytes(out[:n])


def ss(port):
    r = subprocess.run(["ss", "-tinH", "dport", f"= :{port}"],
                       capture_output=True, text=True)
    words = r.stdout.split()
    keep = ("ts", "sack", "bbr", "cubic", "reno")
    return " ".join(w for w in words if w in keep or w.startswith(
        ("wscale:", "rto:", "retrans:", "mss:", "cwnd:")))


def echo(port):
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(1)
    c, _ = ls.accept()
    n = 0
    while True:
        b = c.recv(65536)
        if not b:
            break
        c.sendall(b)
        n += len(b)
    c.shutdown(socket.SHUT_WR)
    c.close()
    print(f"echo: {n} bytes", flush=True)


def client(host, port, size, nodelay):
    s = socket.create_connection((host, port), timeout=60)
    if nodelay:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    data = pattern(size)
    got = bytearray()
    view = []

    def reader():
        while True:
            b = s.recv(65536)
            if not b:
                return
            got.extend(b)

    t0 = time.monotonic()
    th = threading.Thread(target=reader)
    th.start()
    s.sendall(data)
    view.append(ss(port))
    s.shutdown(socket.SHUT_WR)
    th.join(60)
    secs = time.monotonic() - t0
    ok = bytes(got) == data
    print(f"{'ok' if ok else 'MISMATCH'} {len(got)}/{size} bytes in "
          f"{secs:.3f} s | kernel: {view[0]}", flush=True)
    s.close()
    sys.exit(0 if ok else 1)


def wwr(host, port, n, nodelay):
    s = socket.create_connection((host, port), timeout=10)
    if nodelay:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    times = []
    for _ in range(n):
        t0 = time.monotonic()
        s.sendall(b"a" * 50)
        s.sendall(b"b" * 50)
        got = 0
        while got < 100:
            got += len(s.recv(100 - got))
        times.append((time.monotonic() - t0) * 1000)
    s.close()
    print(f"wwr x{n}: median {statistics.median(times):.2f} ms, "
          f"max {max(times):.2f} ms, over 20 ms: "
          f"{sum(t > 20 for t in times)}", flush=True)


def main():
    a = sys.argv[1:]
    if a[0] == "echo":
        echo(int(a[1]))
    elif a[0] == "client":
        client(a[1], int(a[2]), int(a[3]), "nodelay" in a[4:])
    elif a[0] == "wwr":
        wwr(a[1], int(a[2]), int(a[3]), "nodelay" in a[4:])


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Small TCP clients and servers for the kernel reference captures.

Runs inside the namespaces set up by netns.sh: servers in b, clients in a.
Standard library only. Every mode prints what it did and how long it took,
so the record files show the application's view next to the capture.

  reftool.py serve PORT MODE [ARG]
      sink            read until EOF, report bytes and time, close
      echo            echo every read back; close on EOF
      reply N         read 100-byte requests, answer each with N bytes
      stall SECS      accept, do not read for SECS, then drain and close
      unread SECS     accept, sleep SECS, close without reading (RST)
      halfclose SECS  read until EOF, wait SECS, send 2000 bytes, close
  reftool.py connect HOST PORT MODE [ARG] [--nodelay] [--ss NS,NS]
      syn             connect only; report the result and how long it took
      hold SECS       connect, send 5 bytes, read the echo, wait, close
      send NBYTES     connect, send NBYTES, shut down, wait for EOF
      wwr ITER        ITER x (write 50, write 50, read 100)
      halfclose SECS  send 1000 bytes, shut down writing, read until EOF
      linger0         send 1000 bytes, SO_LINGER {1, 0}, close (RST)
  reftool.py lost SENT RECV
      compare two `tcpdump -n -tt -S` texts; print data segments of SENT
      (a -> b) that never show up in RECV
"""
import errno
import os
import re
import socket
import subprocess
import sys
import time

T0 = time.monotonic()


def now():
    return time.monotonic() - T0


def log(msg):
    print(f"[{now():8.3f}] {msg}", flush=True)


def ss(spaces, what):
    """Print `ss -tino` for port-5xxx sockets in each named namespace."""
    for ns in spaces:
        cmd = ["ip", "netns", "exec", ns, "ss", "-tino", "( sport >= :5000"
               " and sport <= :5999 ) or ( dport >= :5000 and"
               " dport <= :5999 )"]
        out = subprocess.run(cmd, capture_output=True, text=True).stdout
        log(f"ss -tino in {ns} ({what}):")
        print(out.rstrip(), flush=True)


def serve(port, mode, arg):
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("0.0.0.0", port))
    ls.listen(16)
    log(f"server: listening on {port}, mode {mode} {arg or ''}".rstrip())
    c, peer = ls.accept()
    log(f"server: accepted {peer[0]}:{peer[1]}")
    try:
        serve_one(c, mode, arg)
    except OSError as e:
        log(f"server: {errno.errorcode.get(e.errno, e.errno)} ({e})")
    c.close()
    ls.close()
    log("server: closed")


def recv_all(c):
    n = 0
    while True:
        d = c.recv(65536)
        if not d:
            return n
        n += len(d)


def serve_one(c, mode, arg):
    if mode == "sink":
        t = now()
        n = recv_all(c)
        log(f"server: EOF after {n} bytes in {now() - t:.3f} s")
    elif mode == "echo":
        while True:
            d = c.recv(65536)
            if not d:
                log("server: EOF")
                break
            c.sendall(d)
    elif mode == "reply":
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        while True:
            req = b""
            while len(req) < 100:
                d = c.recv(100 - len(req))
                if not d:
                    log("server: EOF")
                    return
                req += d
            c.sendall(b"r" * int(arg))
    elif mode == "stall":
        log(f"server: not reading for {arg} s")
        time.sleep(float(arg))
        log("server: reading now")
        n = recv_all(c)
        log(f"server: EOF after {n} bytes")
    elif mode == "unread":
        time.sleep(float(arg))
        log("server: close() with unread data in the receive queue")
    elif mode == "halfclose":
        n = recv_all(c)
        log(f"server: EOF after {n} bytes; still sending for {arg} s")
        time.sleep(float(arg))
        c.sendall(b"s" * 2000)
        log("server: sent 2000 bytes, closing")


def connect(host, port, mode, arg, nodelay, spaces):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if nodelay:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t = now()
    try:
        s.connect((host, port))
    except OSError as e:
        name = errno.errorcode.get(e.errno, e.errno)
        log(f"client: connect failed after {now() - t:.3f} s: {name}")
        return
    log(f"client: connected in {(now() - t) * 1000:.3f} ms")
    if spaces:
        ss(spaces, "after connect")
    try:
        client_one(s, mode, arg, spaces)
    except OSError as e:
        log(f"client: {errno.errorcode.get(e.errno, e.errno)} ({e})")
    s.close()
    log("client: closed")


def client_one(s, mode, arg, spaces):
    if mode == "syn":
        pass
    elif mode == "hold":
        s.sendall(b"hello")
        log(f"client: echo {s.recv(100)!r}")
        if spaces:
            ss(spaces, "established, 5 bytes each way")
        time.sleep(float(arg))
    elif mode == "send":
        n = int(arg)
        t = now()
        s.sendall(b"x" * n)
        log(f"client: sendall({n}) returned after {now() - t:.3f} s")
        if spaces:
            ss(spaces, "after sendall")
        s.shutdown(socket.SHUT_WR)
        s.recv(1)
        log(f"client: EOF from server, {now() - t:.3f} s after the first byte")
    elif mode == "wwr":
        times = []
        for i in range(int(arg)):
            t = time.monotonic()
            s.send(b"h" * 50)
            s.send(b"b" * 50)
            got = 0
            while got < 100:
                got += len(s.recv(100 - got))
            times.append((time.monotonic() - t) * 1000)
            log(f"client: request {i + 1:2d}: {times[-1]:7.3f} ms")
        times.sort()
        log(f"client: min {times[0]:.3f} ms, median "
            f"{times[len(times) // 2]:.3f} ms, max {times[-1]:.3f} ms")
    elif mode == "halfclose":
        s.sendall(b"c" * 1000)
        s.shutdown(socket.SHUT_WR)
        log("client: sent 1000 bytes, shutdown(SHUT_WR)")
        time.sleep(float(arg) / 2)
        if spaces:
            ss(spaces, "client half-closed, server still open")
        n = recv_all(s)
        log(f"client: read {n} bytes, then EOF")
    elif mode == "linger0":
        s.sendall(b"c" * 1000)
        time.sleep(0.2)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                     (1).to_bytes(4, "little") + (0).to_bytes(4, "little"))
        log("client: SO_LINGER {1, 0}, close()")
    elif mode == "readreset":
        s.sendall(b"c" * 1000)
        log("client: sent 1000 bytes, reading")
        d = s.recv(100)
        log(f"client: recv returned {d!r}")


SEG = re.compile(r"^(\d+\.\d+) IP (\S+) > (\S+): Flags \[([^\]]*)\], "
                 r"seq (\d+):(\d+),")


def segs(path):
    out = []
    with open(path) as f:
        for line in f:
            m = SEG.match(line)
            if m and m.group(2).startswith("10.0.3.1."):
                out.append((m.group(1), int(m.group(5)), int(m.group(6)),
                            m.group(4)))
    return out


def lost(sent, recv):
    sent_segs = segs(sent)
    # A segment counts as delivered once per copy seen on the receive side.
    have = {}
    for _, a, b, _ in segs(recv):
        have[(a, b)] = have.get((a, b), 0) + 1
    n = 0
    for t, a, b, fl in sent_segs:
        if have.get((a, b), 0) > 0:
            have[(a, b)] -= 1
            continue
        n += 1
        print(f"{t} seq {a}:{b} ({b - a} bytes) [{fl}] dropped")
    print(f"{n} of {len(sent_segs)} data segments from 10.0.3.1 dropped")


def main():
    a = sys.argv[1:]
    flags = [x for x in a if x.startswith("--")]
    a = [x for x in a if not x.startswith("--")]
    nodelay = "--nodelay" in flags
    spaces = []
    for f in flags:
        if f.startswith("--ss="):
            spaces = f[5:].split(",")
    if a[0] == "serve":
        serve(int(a[1]), a[2], a[3] if len(a) > 3 else None)
    elif a[0] == "connect":
        connect(a[1], int(a[2]), a[3], a[4] if len(a) > 4 else None,
                nodelay, spaces)
    elif a[0] == "lost":
        lost(a[1], a[2])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    os.environ.setdefault("PYTHONUNBUFFERED", "1")
    main()

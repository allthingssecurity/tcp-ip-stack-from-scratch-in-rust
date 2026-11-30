#!/usr/bin/env python3
"""A client that measures whether it can still connect.

  connect.py HOST PORT N TIMEOUT GAP

N times: connect to HOST:PORT through the kernel's stack, send one line,
wait for it to come back, close; print how long the connect took (or
"timeout" after TIMEOUT seconds, connect and echo together), then wait
GAP seconds. The kernel's client sends its SYN again after about 1 s and 2 s,
so a connect that takes about 1000 or 2000 ms lost its first SYNs.
"""
import socket
import statistics
import sys
import time

host, port = sys.argv[1], int(sys.argv[2])
n, timeout, gap = int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5])
times = []
for i in range(n):
    t0 = time.monotonic()
    s = socket.socket()
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        t1 = time.monotonic()
        s.sendall(b"ping\n")
        back = s.recv(16)
        ok = "echo ok" if back == b"ping\n" else f"echo {back!r}"
        ms = (t1 - t0) * 1000
        times.append(ms)
        print(f"attempt {i + 1}: connected in {ms:.1f} ms, {ok}", flush=True)
    except (socket.timeout, OSError) as e:
        why = "timeout" if isinstance(e, socket.timeout) else e.strerror
        print(f"attempt {i + 1}: {why} after "
              f"{(time.monotonic() - t0) * 1000:.0f} ms", flush=True)
    finally:
        s.close()
    time.sleep(gap)
med = f", median {statistics.median(times):.1f} ms" if times else ""
print(f"connected {len(times)} of {n}{med}")

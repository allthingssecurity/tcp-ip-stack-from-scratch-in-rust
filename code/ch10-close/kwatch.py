#!/usr/bin/env python3
"""kwatch.py PORT SECS: the kernel's sockets on PORT as `ss -tino` shows
them, sampled every 5 ms for SECS seconds. Prints a socket's line (state,
queues, addresses, timer) whenever its state changes, and "gone" when it
disappears, each with the time in tcpdump -tt's clock."""
import subprocess
import sys
import time

port, secs = sys.argv[1], float(sys.argv[2])
filt = ["state", "all", f"( sport = :{port} or dport = :{port} )"]
last = {}
end = time.time() + secs
while time.time() < end:
    out = subprocess.run(["ss", "-tino"] + filt, capture_output=True,
                         text=True).stdout.splitlines()[1:]
    now = time.time()
    seen = {}
    for line in out:
        if line[:1] in ("\t", " "):
            continue  # the -i line under each socket
        f = line.split()
        if len(f) < 5 or f[0] == "LISTEN":
            continue
        key = (f[3], f[4])
        seen[key] = f[0]
        if last.get(key) != f[0]:
            print(f"{now:.6f} {line}", flush=True)
    for key, state in last.items():
        if key not in seen:
            print(f"{now:.6f} {state} {key[0]} {key[1]} gone", flush=True)
    last = seen
    time.sleep(0.005)

#!/usr/bin/env python3
"""Chapter 14: the HTTP benchmark's table, from the raw files.

For every results/raw/ch14-http-TAG-MODE-ROUND-{server,client}.txt pair:
wrk's requests/s and p50/p99 for each load, and the server's busy CPU
time per request, from the /proc/stat samples (taken once a second) that
fall inside the load's window, one second in from each end. Busy is
user + nice + system + irq + softirq over both CPUs of the VM, so it
counts the NIC's interrupt and softirq work and the kernel's TCP as well
as the server process. Prints median (min-max) over the rounds.

Usage: python3 summarize.py TAG [MODE ...]   (run from anywhere)
"""

import glob
import os
import re
import statistics
import sys

RAW = os.path.join(os.path.dirname(__file__), "..", "..", "results", "raw")
LOADS = ["c1", "c50", "c50-16k"]
HZ = 100  # USER_HZ: /proc/stat counts in hundredths of a second


def samples(text, marker):
    """[(t, {cpu: (busy, softirq, total)})] after the marker line."""
    out, cur = [], None
    on = False
    for line in text.splitlines():
        if line.startswith(marker):
            on = True
            continue
        if not on:
            continue
        f = line.split()
        if not f:
            continue
        if f[0] == "t":
            cur = (float(f[1]), {})
            out.append(cur)
        elif f[0].startswith("cpu") and cur is not None:
            v = [int(x) for x in f[1:9]]
            user, nice, system, idle, iowait, irq, softirq, steal = v
            busy = user + nice + system + irq + softirq
            cur[1][f[0]] = (busy, softirq, busy + idle + iowait + steal)
    return [s for s in out if s[1]]


def busy_in(smp, t0, t1):
    """Busy CPUs (sum over CPUs) and per-CPU (busy, softirq) shares."""
    inside = [s for s in smp if t0 + 1 <= s[0] <= t1 - 1]
    if len(inside) < 2:
        return None
    a, b = inside[0], inside[-1]
    secs = b[0] - a[0]
    total = 0.0
    per = {}
    for cpu in sorted(a[1]):
        db = (b[1][cpu][0] - a[1][cpu][0]) / HZ
        ds = (b[1][cpu][1] - a[1][cpu][1]) / HZ
        total += db / secs
        per[cpu] = (db / secs, ds / secs)
    return total, per


def usec(s):
    m = re.match(r"([\d.]+)(us|ms|s)$", s)
    if not m:
        return None
    v = float(m.group(1))
    return v * {"us": 1, "ms": 1e3, "s": 1e6}[m.group(2)]


def loads(text):
    """{load: dict(t0, t1, rps, p50, p99, errors)} from a client file."""
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"== load (\S+) start (\S+) end (\S+)", line)
        if m:
            cur = {"t0": float(m.group(2)), "t1": float(m.group(3)),
                   "errors": ""}
            out[m.group(1)] = cur
            continue
        if line.startswith("== client"):
            cur = None
        if cur is None:
            continue
        f = line.split()
        if line.startswith("Requests/sec:"):
            cur["rps"] = float(f[1])
        elif f and f[0] == "50%":
            cur["p50"] = usec(f[1])
        elif f and f[0] == "99%":
            cur["p99"] = usec(f[1])
        elif "Socket errors" in line or "Non-2xx" in line:
            cur["errors"] += line.strip() + " "
    return out


def med(xs, fmt):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "-"
    m = statistics.median(xs)
    if len(xs) == 1:
        return fmt(m)
    return f"{fmt(m)} ({fmt(min(xs))}-{fmt(max(xs))})"


def main():
    tag = sys.argv[1]
    modes = sys.argv[2:] or ["zc", "copy", "tap", "nginx", "kernel"]
    rows = {}
    for mode in modes:
        pat = os.path.join(RAW, f"ch14-http-{tag}-{mode}-*-client.txt")
        for cf in sorted(glob.glob(pat)):
            rnd = cf.rsplit("-", 2)[1]
            sf = cf.replace("-client.txt", "-server.txt")
            ct, st = open(cf).read(), open(sf).read()
            srv = samples(st, "== /proc/stat samples")
            cli = samples(ct, "== client /proc/stat samples")
            ld = loads(ct)
            if ld and srv:
                # The server's own background: after the last load, until
                # the server stops (wrk is done, the server still runs).
                t_end = max(r["t1"] for r in ld.values())
                idle = busy_in(srv, t_end + 1, srv[-1][0] + 1)
                rows.setdefault((mode, "idle"), []).append(
                    {"cpu": idle[0] if idle else None})
            for load, r in ld.items():
                b = busy_in(srv, r["t0"], r["t1"])
                c = busy_in(cli, r["t0"], r["t1"])
                rps = r.get("rps")
                row = rows.setdefault((mode, load), [])
                row.append({
                    "round": rnd, "rps": rps, "p50": r.get("p50"),
                    "p99": r.get("p99"), "errors": r["errors"],
                    "cpu": b[0] if b else None,
                    "per": b[1] if b else {},
                    "us_req": b[0] / rps * 1e6 if b and rps else None,
                    "client": c[0] if c else None,
                })
    print(f"# chapter 14 HTTP benchmark, tag {tag}: median (min-max) of "
          f"the rounds; server CPU = busy share summed over its CPUs")
    for load in LOADS:
        print(f"\n== {load}")
        print(f"{'mode':<8} {'n':>2} {'requests/s':<28} {'p50 us':<22} "
              f"{'p99 us':<22} {'server CPUs':<20} {'us/request':<20} "
              f"{'cpu0 softirq':<14} {'client CPUs'}")
        for mode in modes:
            rs = rows.get((mode, load), [])
            if not rs:
                continue
            si0 = [r["per"].get("cpu0", (0, 0))[1] for r in rs if r["per"]]
            print(f"{mode:<8} {len(rs):>2} "
                  f"{med([r['rps'] for r in rs], lambda v: f'{v:,.0f}'):<28} "
                  f"{med([r['p50'] for r in rs], lambda v: f'{v:,.0f}'):<22} "
                  f"{med([r['p99'] for r in rs], lambda v: f'{v:,.0f}'):<22} "
                  f"{med([r['cpu'] for r in rs], lambda v: f'{v:.3f}'):<20} "
                  f"{med([r['us_req'] for r in rs], lambda v: f'{v:.2f}'):<20} "
                  f"{med(si0, lambda v: f'{100 * v:.0f}%'):<14} "
                  f"{med([r['client'] for r in rs], lambda v: f'{v:.2f}')}")
            for r in rs:
                if r["errors"]:
                    print(f"   round {r['round']}: {r['errors']}")
    print("\n== idle: server CPUs busy after the loads (background)")
    for mode in modes:
        rs = rows.get((mode, "idle"), [])
        print(f"{mode:<8} {med([r['cpu'] for r in rs], lambda v: f'{v:.3f}')}")
    print("\n== per round (mode load round: requests/s, server CPUs, "
          "us/request, per-CPU busy/softirq)")
    for (mode, load), rs in rows.items():
        if load == "idle":
            continue
        for r in rs:
            per = " ".join(f"{c}={100 * b:.0f}%/{100 * s:.0f}%"
                           for c, (b, s) in sorted(r["per"].items()))
            cpu = f"{r['cpu']:.3f}" if r["cpu"] is not None else "-"
            us = f"{r['us_req']:.2f}" if r["us_req"] is not None else "-"
            print(f"{mode} {load} {r['round']}: {r['rps']} rps, {cpu}, "
                  f"{us} us, {per}")


if __name__ == "__main__":
    main()

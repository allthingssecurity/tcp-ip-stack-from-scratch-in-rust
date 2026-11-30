#!/usr/bin/env python3
"""Chapter 15: the scaling table, from the raw files.

For every results/raw/ch15-http-N-MODE-ROUND-{server,client}.txt pair:
wrk's requests/s and p50/p99, the server's busy CPUs and busy CPU time
per request (all CPUs of the VM: user + nice + system + irq + softirq,
from /proc/stat samples inside the load's window, one second in from
each end), the busiest CPU of the server, and the client's busy CPUs
out of all it has. Prints median (min-max) over the rounds per N and
mode, then every run.

Usage: python3 summarize.py [--tag TAG] [--kind http|h2] [MODE ...]
  http: wrk, one request at a time (ch15-http-*); h2: h2load, pipelined
  (ch15-h2-*). --tag final reads ch15-final-http-* (mac-bench.sh TAG=).
"""

import glob
import os
import re
import statistics
import sys

RAW = os.path.join(os.path.dirname(__file__), "..", "..", "results", "raw")
HZ = 100  # USER_HZ


def samples(text, marker):
    out, cur, on = [], None, False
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
    """(busy CPUs summed, {cpu: (busy share, softirq share)}, n CPUs)."""
    inside = [s for s in smp if t0 + 1 <= s[0] <= t1 - 1]
    if len(inside) < 2:
        return None
    a, b = inside[0], inside[-1]
    secs = b[0] - a[0]
    total, per = 0.0, {}
    for cpu in sorted(a[1], key=lambda c: int(c[3:])):
        db = (b[1][cpu][0] - a[1][cpu][0]) / HZ / secs
        ds = (b[1][cpu][1] - a[1][cpu][1]) / HZ / secs
        total += db
        per[cpu] = (db, ds)
    return total, per, len(per)


def usec(s):
    m = re.match(r"([\d.]+)(us|ms|s)$", s)
    if not m:
        return None
    return float(m.group(1)) * {"us": 1, "ms": 1e3, "s": 1e6}[m.group(2)]


def load(text):
    r = {"errors": ""}
    for line in text.splitlines():
        m = re.match(r"== load (\S+) start (\S+) end (\S+)", line)
        if m:
            r["t0"], r["t1"] = float(m.group(2)), float(m.group(3))
            continue
        f = line.split()
        if line.startswith("Requests/sec:"):
            r["rps"] = float(f[1])
        elif f and f[0] == "50%":
            r["p50"] = usec(f[1])
        elif f and f[0] == "99%":
            r["p99"] = usec(f[1])
        elif "Socket errors" in line or "Non-2xx" in line:
            r["errors"] += line.strip() + " "
    return r if "t0" in r else None


def med(xs, fmt):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "-"
    m = statistics.median(xs)
    if len(xs) == 1:
        return fmt(m)
    return f"{fmt(m)} ({fmt(min(xs))}-{fmt(max(xs))})"


def main():
    args = sys.argv[1:]
    kind, tag = "http", ""
    if args[:1] == ["--tag"]:
        tag, args = args[1] + "-", args[2:]
    if args[:1] == ["--kind"]:
        kind, args = args[1], args[2:]
    modes = args or ["rnet", "nginx", "recho"]
    rows = {}
    pat = os.path.join(RAW, f"ch15-{tag}{kind}-*-client.txt")
    for cf in sorted(glob.glob(pat)):
        name = rf"ch15-{tag}{kind}-(\d+)-(\w+)-(\d+)-client\.txt$"
        m = re.search(name, cf)
        if not m or m.group(2) not in modes:
            continue
        n, mode, rnd = int(m.group(1)), m.group(2), m.group(3)
        sf = cf.replace("-client.txt", "-server.txt")
        ct, st = open(cf).read(), open(sf).read()
        r = load(ct)
        if not r:
            continue
        srv = busy_in(samples(st, "== /proc/stat samples"), r["t0"], r["t1"])
        cli = busy_in(samples(ct, "== client /proc/stat samples"),
                      r["t0"], r["t1"])
        rps = r.get("rps")
        rows.setdefault((n, mode), []).append({
            "round": rnd, "rps": rps, "p50": r.get("p50"),
            "p99": r.get("p99"), "errors": r["errors"],
            "cpu": srv[0] if srv else None,
            "per": srv[1] if srv else {},
            "top": max(b for b, _ in srv[1].values()) if srv else None,
            "us_req": srv[0] / rps * 1e6 if srv and rps else None,
            "client": cli[0] if cli else None,
            "client_n": cli[2] if cli else None,
            "client_top": (max(b for b, _ in cli[1].values())
                           if cli else None),
        })
    print(f"# chapter 15 scaling ({kind}): median (min-max) of the rounds; "
          "server CPUs = busy share summed over all its CPUs")
    print(f"{'N':>2} {'mode':<6} {'n':>2} {'requests/s':<30} "
          f"{'p50 us':<18} {'p99 us':<22} {'server CPUs':<20} "
          f"{'us/request':<20} {'client CPUs (of all)':<24}")
    for (n, mode) in sorted(rows):
        rs = rows[(n, mode)]
        cn = rs[0]["client_n"]
        print(f"{n:>2} {mode:<6} {len(rs):>2} "
              f"{med([r['rps'] for r in rs], lambda v: f'{v:,.0f}'):<30} "
              f"{med([r['p50'] for r in rs], lambda v: f'{v:,.0f}'):<18} "
              f"{med([r['p99'] for r in rs], lambda v: f'{v:,.0f}'):<22} "
              f"{med([r['cpu'] for r in rs], lambda v: f'{v:.2f}'):<20} "
              f"{med([r['us_req'] for r in rs], lambda v: f'{v:.2f}'):<20} "
              f"{med([r['client'] for r in rs], lambda v: f'{v:.2f}')}"
              f" (of {cn})")
        for r in rs:
            if r["errors"]:
                print(f"   round {r['round']}: {r['errors']}")
    print("\n== per run: requests/s, server CPUs, us/request, busiest "
          "client CPU, server CPUs busy/softirq")
    for (n, mode) in sorted(rows):
        for r in rows[(n, mode)]:
            per = " ".join(f"{c[3:]}={100 * b:.0f}/{100 * s:.0f}"
                           for c, (b, s) in r["per"].items())
            cpu = f"{r['cpu']:.2f}" if r["cpu"] is not None else "-"
            us = f"{r['us_req']:.2f}" if r["us_req"] is not None else "-"
            ct = (f"{100 * r['client_top']:.0f}%"
                  if r["client_top"] is not None else "-")
            print(f"N={n} {mode} {r['round']}: {r['rps']:,.0f} rps, {cpu}, "
                  f"{us} us, client top {ct}; {per}")


if __name__ == "__main__":
    main()

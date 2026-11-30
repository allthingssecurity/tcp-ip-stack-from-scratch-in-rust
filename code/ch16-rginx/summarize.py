#!/usr/bin/env python3
"""Chapter 16: the benchmark's table, from the raw files.

Reads results/raw/ch16-bench-TAG-MODE-ROUND.txt (dryrun.sh: the client's
output, then "== server" and the server's) or the pair
ch16-bench-TAG-MODE-ROUND-{client,server}.txt (mac-bench.sh, two VMs).
For every load: requests/s (wrk, wrk2 or h2load), p50/p99/p999 in us
(wrk's are from the request's sending, wrk2's from when it was due), the
server's own count, and busy CPU time per request on the server VM from
its /proc/stat samples inside the load's window, one second in from each
end: user + nice + system + irq + softirq summed over its CPUs, so the
NIC's interrupts and the kernel's TCP count along with the server
process. Prints median (min-max) over the rounds.

Usage: python3 summarize.py TAG [MODE ...]
"""

import glob
import os
import re
import statistics
import sys

RAW = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..",
                   "results", "raw")
HZ = 100  # USER_HZ


def samples(text, marker):
    """[(t, {cpu: busy_ticks})] after the marker line."""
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
            cur[1][f[0]] = v[0] + v[1] + v[2] + v[5] + v[6]
        elif f[0].startswith("=="):
            on = False
    return [s for s in out if s[1]]


def busy(smp, t0, t1):
    inside = [s for s in smp if t0 + 1 <= s[0] <= t1 - 1]
    if len(inside) < 2:
        return None
    a, b = inside[0], inside[-1]
    return sum(b[1][c] - a[1][c] for c in a[1]) / HZ / (b[0] - a[0])


def loads(text):
    out, cur = {}, None
    for line in text.splitlines():
        m = re.match(r"== load (\S+) start (\S+) end (\S+)", line)
        if m:
            cur = {"t0": float(m.group(2)), "t1": float(m.group(3)),
                   "errors": ""}
            out[m.group(1)] = cur
            continue
        if cur is None:
            continue
        if line.startswith("== ") and not line.startswith("== result"):
            cur = None
            continue
        m = re.match(r"== result requests (\d+) secs \S+ rps (\S+) p50 (\d+) "
                     r"p99 (\d+) p999 (\d+) max \d+ errors (.*)", line)
        if line.startswith("== result") and m:
            cur.update(rps=float(m.group(2)), p50=int(m.group(3)),
                       p99=int(m.group(4)), p999=int(m.group(5)))
            errs = [int(x) for x in re.findall(r"\d+", m.group(6))]
            if any(errs):
                cur["errors"] += "errors " + m.group(6) + " "
        m = re.match(r"finished in .*?, ([\d.]+) req/s", line)
        if m:
            cur["rps"] = float(m.group(1))
        m = re.match(r"requests: .* (\d+) succeeded, (\d+) failed, "
                     r"(\d+) errored, (\d+) timeout", line)
        if m and any(int(x) for x in m.groups()[1:]):
            cur["errors"] += line + " "
        if "Non-2xx" in line:
            cur["errors"] += line.strip() + " "
        m = re.match(r"server requests (-?\d+)", line)
        if m:
            cur["served"] = int(m.group(1))
    return out


def med(xs, fmt):
    xs = [x for x in xs if x is not None]
    if not xs:
        return "-"
    m = statistics.median(xs)
    if len(xs) == 1:
        return fmt(m)
    return f"{fmt(m)} ({fmt(min(xs))}-{fmt(max(xs))})"


def runs(tag, mode):
    """[(round, client text, server text)]"""
    out = []
    for f in sorted(glob.glob(os.path.join(RAW,
                                           f"ch16-bench-{tag}-{mode}-*.txt"))):
        base = os.path.basename(f)[:-4]
        rnd = base[len(f"ch16-bench-{tag}-{mode}-"):]
        if rnd.endswith("-server"):
            continue
        text = open(f).read()
        if rnd.endswith("-client"):
            rnd = rnd[:-7]
            srv = open(f.replace("-client.txt", "-server.txt")).read()
            out.append((rnd, text, srv))
        else:
            cli, _, srv = text.partition("\n== server\n")
            out.append((rnd, cli, srv))
    return out


def main():
    tag, modes = sys.argv[1], sys.argv[2:] or ["nginx", "rginx-tap"]
    rows, order = {}, []
    for mode in modes:
        for rnd, cli, srv in runs(tag, mode):
            ss = samples(srv, "== /proc/stat samples")
            cs = samples(cli, "== client /proc/stat samples")
            for load, r in loads(cli).items():
                if load not in order:
                    order.append(load)
                b = busy(ss, r["t0"], r["t1"])
                rps = r.get("rps")
                rows.setdefault((mode, load), []).append({
                    "round": rnd, "rps": rps, "p50": r.get("p50"),
                    "p99": r.get("p99"), "p999": r.get("p999"),
                    "served": r.get("served"), "errors": r["errors"],
                    "cpu": b, "us": b / rps * 1e6 if b and rps else None,
                    "client": busy(cs, r["t0"], r["t1"]),
                })
    print(f"# chapter 16 benchmark, tag {tag}: median (min-max) over rounds;"
          f" latencies in us; server CPUs = busy CPUs summed over the VM")
    n0 = lambda v: f"{v:,.0f}"
    for load in order:
        print(f"\n== {load}")
        print(f"{'mode':<10} {'n':>2} {'requests/s':<26} {'p50':<18} "
              f"{'p99':<20} {'p999':<22} {'server CPUs':<18} "
              f"{'us/request':<18} {'client CPUs'}")
        for mode in modes:
            rs = rows.get((mode, load), [])
            if not rs:
                continue
            print(f"{mode:<10} {len(rs):>2} "
                  f"{med([r['rps'] for r in rs], n0):<26} "
                  f"{med([r['p50'] for r in rs], n0):<18} "
                  f"{med([r['p99'] for r in rs], n0):<20} "
                  f"{med([r['p999'] for r in rs], n0):<22} "
                  f"{med([r['cpu'] for r in rs], lambda v: f'{v:.2f}'):<18} "
                  f"{med([r['us'] for r in rs], lambda v: f'{v:.2f}'):<18} "
                  f"{med([r['client'] for r in rs], lambda v: f'{v:.2f}')}")
            for r in rs:
                if r["errors"]:
                    print(f"   round {r['round']}: {r['errors']}")
    print("\n== per round: mode load round: requests/s, server count, "
          "server CPUs, us/request")
    for (mode, load), rs in rows.items():
        for r in rs:
            cpu = f"{r['cpu']:.2f}" if r["cpu"] is not None else "-"
            us = f"{r['us']:.2f}" if r["us"] is not None else "-"
            print(f"{mode} {load} {r['round']}: {r['rps']}, {r['served']}, "
                  f"{cpu}, {us}")


if __name__ == "__main__":
    main()

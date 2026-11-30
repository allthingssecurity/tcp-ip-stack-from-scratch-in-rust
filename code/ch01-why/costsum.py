#!/usr/bin/env python3
"""Turn cost.sh's raw files into per-request numbers.

  costsum.py run MODE RUN WRK STAT0 STAT1 SIRQ0 SIRQ1
  costsum.py trace MODE WRK BPFTRACE PERFSTAT
"""
import re
import sys

TICK_US = 10000  # /proc/stat counts USER_HZ = 100 ticks per second


def wrk(path):
    t = open(path).read()
    n = int(re.search(r"(\d+) requests in", t).group(1))
    rps = float(re.search(r"Requests/sec:\s+([\d.]+)", t).group(1))
    lat = re.search(r"Latency\s+(\S+)", t).group(1)
    err = re.search(r"Socket errors:.*", t)
    return n, rps, lat, err.group(0) if err else "no socket errors"


def stat(path):
    cpus = {}
    for line in open(path):
        f = line.split()
        if f[0].startswith("cpu"):
            cpus[f[0]] = [int(x) for x in f[1:8]]
    return cpus


def sirq(path):
    d = {}
    for line in open(path):
        f = line.split()
        d[f[0].rstrip(":")] = sum(int(x) for x in f[1:])
    return d


def run(mode, r, w, s0, s1, q0, q1):
    n, rps, lat, err = wrk(w)
    a, b = stat(s0), stat(s1)
    out = [f"RUN mode={mode} run={r} requests={n} rps={rps:.0f} "
           f"latency_avg={lat} ({err})"]
    for cpu in ("cpu", "cpu0", "cpu1"):
        d = [y - x for x, y in zip(a[cpu], b[cpu])]
        user, sys_, irq, soft = d[0] + d[1], d[2], d[5], d[6]
        busy = user + sys_ + irq + soft
        name = "both CPUs" if cpu == "cpu" else cpu
        out.append(
            f"  {name:9}: per request {busy * TICK_US / n:6.1f} us busy"
            f" = user {user * TICK_US / n:5.1f} + system"
            f" {sys_ * TICK_US / n:5.1f} + softirq {soft * TICK_US / n:5.1f}"
            f" + irq {irq * TICK_US / n:4.1f}; kernel share"
            f" {100 * (sys_ + soft + irq) / max(busy, 1):4.1f}%")
    qa, qb = sirq(q0), sirq(q1)
    out.append("  softirqs per request: " + ", ".join(
        f"{k} {(qb[k] - qa[k]) / n:.2f}" for k in ("NET_RX", "NET_TX")))
    print("\n".join(out))


def trace(mode, w, bt, perf):
    n, rps, lat, err = wrk(w)
    print(f"TRACE mode={mode} requests={n} (rps under tracing {rps:.0f})")
    maps = {}
    for line in open(bt):
        m = re.match(r"@(\w+)\[(.*)\]: (\d+)", line)
        if not m:
            continue
        name, key = m.group(1), m.group(2)
        if name == "sys":  # @sys[comm, probe]
            name, key = key.split(", ", 1)
        maps.setdefault(name, []).append((key, int(m.group(3))))
    for name, title in (("nginx", "nginx system calls"),
                        ("wrk", "wrk system calls"),
                        ("fn", "kernel functions (all processes)"),
                        ("softirq", "softirqs (vector 2 = NET_TX,"
                         " 3 = NET_RX)")):
        rows = sorted(maps.get(name, []), key=lambda x: -x[1])
        total = sum(c for _, c in rows)
        print(f"  {title}: {total / n:.2f} per request")
        for k, c in rows:
            if c / n >= 0.01:
                k = k.replace("tracepoint:syscalls:sys_enter_", "")
                k = k.replace("kprobe:", "")
                print(f"    {k:28} {c / n:7.2f}")
    print("  perf stat -a, per request:")
    for line in open(perf):
        f = line.strip().split(",")
        if len(f) > 3 and f[0].replace(".", "").isdigit():
            print(f"    {f[2]:28} {float(f[0]) / n:7.2f}")


if __name__ == "__main__":
    if sys.argv[1] == "run":
        run(*sys.argv[2:9])
    else:
        trace(*sys.argv[2:6])

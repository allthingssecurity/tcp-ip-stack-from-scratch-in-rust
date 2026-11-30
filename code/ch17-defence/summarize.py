#!/usr/bin/env python3
"""Chapter 17: the campaign's results as two tables.

1. per target and route: exec/s, edges reached and bugs per run, as the
   median of the runs with the lowest and highest in brackets;
2. every bug signature: which routes found it, in how many runs, and the
   earliest time into a run.

Usage: summarize.py OUT [OUT...]   (folders campaign.sh wrote)
"""
import os
import re
import statistics
import sys

ROUTE = {"libfuzzer": "a libFuzzer", "rfuzz": "b rfuzz", "gen": "c generator"}
NAME = {"libfuzzer": "a", "rfuzz": "b", "gen": "c"}


def spread(v):
    if not v:
        return "-"
    m = statistics.median(v)
    return f"{m:.0f} [{min(v):.0f}-{max(v):.0f}]"


def main():
    rows = {}
    order = []
    bugs = {}
    msgs = {}
    for out in sys.argv[1:]:
        for line in open(os.path.join(out, "results.txt")):
            if not line.startswith("RESULT"):
                continue
            kv = dict(x.split("=", 1) for x in line.split()[1:] if "=" in x)
            key = (kv["target"], kv["engine"])
            if kv["target"] not in order:
                order.append(kv["target"])
            r = rows.setdefault(key, {"eps": [], "edges": [], "bugs": []})
            for k in ("eps", "edges", "bugs"):
                r[k].append(float(kv[k]))
            # Bugs: from the run's log, with the time each was first hit.
            d = {"libfuzzer": "a", "rfuzz": "b", "gen": "c"}[kv["engine"]]
            log = os.path.join(out, kv["target"], f"{d}{kv['run']}.log")
            if not os.path.exists(log):
                continue
            for m in re.finditer(r"NEW BUG at ([\d.]+)s[^:]*: (\S+) ?(.*)",
                                 open(log, errors="replace").read()):
                t, sig, msg = float(m.group(1)), m.group(2), m.group(3)
                b = bugs.setdefault((kv["target"], sig), {})
                runs, first = b.get(kv["engine"], (0, 1e9))
                b[kv["engine"]] = (runs + 1, min(first, t))
                msgs[(kv["target"], sig)] = msg[:70]
    print(f"{'target':7} {'route':12} {'exec/s':>22} {'edges':>16} "
          f"{'bugs/run':>10}")
    for t in order:
        for e in ("libfuzzer", "rfuzz", "gen"):
            r = rows.get((t, e))
            if not r:
                continue
            print(f"{t:7} {ROUTE[e]:12} {spread(r['eps']):>22} "
                  f"{spread(r['edges']):>16} {spread(r['bugs']):>10}")
    print()
    print("bug signature (target): found by route in runs, earliest time")
    for (t, sig), b in sorted(bugs.items()):
        found = ", ".join(f"{NAME[e]} {n}x {s:.1f}s"
                          for e, (n, s) in sorted(b.items(),
                                                  key=lambda x: NAME[x[0]]))
        print(f"{sig} ({t}): {found}\n    {msgs[(t, sig)]}")


main()

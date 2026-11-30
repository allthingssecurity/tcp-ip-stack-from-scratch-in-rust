#!/usr/bin/env python3
"""Summarise iperf3 -J runs for f-cc.sh.

  iperf-sum.py one RUN.json CC LOSS RUN   one result line
  iperf-sum.py table RESULTS.txt          mean, min, max per (loss, cc)
"""
import json
import sys


def one(path, cc, loss, run):
    j = json.load(open(path))
    e = j["end"]
    s, r = e["sum_sent"], e["sum_received"]
    used = e.get("sender_tcp_congestion", "?")
    print(f"RESULT cc={cc} loss={loss}% run={run} sender_cc={used} "
          f"received_mbit={r['bits_per_second'] / 1e6:.1f} "
          f"sent_mbit={s['bits_per_second'] / 1e6:.1f} "
          f"retransmits={s.get('retransmits')} "
          f"seconds={r['seconds']:.2f} "
          f"cpu_sender={e['cpu_utilization_percent']['host_total']:.1f}%")


def table(path):
    rows = {}
    for line in open(path):
        f = dict(x.split("=", 1) for x in line.split()[1:])
        key = (f["loss"], f["cc"])
        rows.setdefault(key, []).append(
            (float(f["received_mbit"]), f["retransmits"]))
    print(f"{'loss':>5} {'cc':6} {'mean':>8} {'min':>8} {'max':>8}"
          "  retransmits per run")
    for (loss, cc), v in rows.items():
        m = [x[0] for x in v]
        print(f"{loss:>5} {cc:6} {sum(m) / len(m):8.1f} {min(m):8.1f} "
              f"{max(m):8.1f}  {' '.join(x[1] for x in v)}")


if __name__ == "__main__":
    if sys.argv[1] == "one":
        one(*sys.argv[2:6])
    else:
        table(sys.argv[2])

#!/usr/bin/env python3
"""Count what rnet is made of: lines of Rust, unsafe blocks, dependencies.

Runs anywhere with python3, from the book's root or code/: no build.
A line counts as code when it is not blank and not a comment line
(// /// //! or inside /* */); code with a comment after it counts as code.
A #[cfg(test)] item (a `mod tests { .. }`) counts as test code, as do the
files in tests/. Usage: python3 code/ch19-design/count.py
"""
import collections
import glob
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))
RNET = os.path.join(os.path.dirname(HERE), "rnet")


def classify(path):
    """(code, comment, test) line counts of one Rust file."""
    code = comm = test = 0
    in_block = in_test = started = False
    depth = 0
    for raw in open(path, encoding="utf-8"):
        s = raw.strip()
        if not s:
            continue
        if in_block:
            comm += 1
            in_block = "*/" not in s
            continue
        if s.startswith("/*"):
            comm += 1
            in_block = "*/" not in s
            continue
        if s.startswith("//"):
            comm += 1
            continue
        if s == "#[cfg(test)]" and not in_test:
            in_test, depth, started = True, 0, False
            test += 1
            continue
        if in_test:
            test += 1
            t = re.sub(r'"(\\.|[^"\\])*"', '""', s)
            t = re.sub(r"'(\\.|[^'\\])'", "''", t).split("//")[0]
            depth += t.count("{") - t.count("}")
            started = started or "{" in t
            if (started and depth <= 0) or (not started and t.endswith(";")):
                in_test = False
            continue
        code += 1
    return code, comm, test


GROUPS = [  # (name, test on the path under src/)
    ("dev (TAP, AF_XDP, RSS)", lambda f: f.startswith("dev/")),
    ("eth, arp", lambda f: f in ("eth.rs", "arp.rs")),
    ("ipv4, icmp, udp, checksum",
     lambda f: f.startswith("ipv4/") or f in ("icmp.rs", "udp.rs",
                                              "checksum.rs")),
    ("tcp (tcp/ and stack/tcp.rs)",
     lambda f: f.startswith("tcp/") or f == "stack/tcp.rs"),
    ("stack, socket", lambda f: f in ("stack.rs", "socket.rs")),
    ("exec", lambda f: f.startswith("exec/")),
    ("run", lambda f: f == "run.rs"),
    ("config, trace, stats, time, ...", lambda f: True),
]
SIM = lambda f: f == "sim.rs" or f.startswith("sim/")  # noqa: E731


def rs(base):
    return sorted(glob.glob(os.path.join(base, "**", "*.rs"), recursive=True))


def total(files):
    t = [0, 0, 0]
    for p in files:
        for i, v in enumerate(classify(p)):
            t[i] += v
    return t


def main():
    src = os.path.join(RNET, "src")
    groups = collections.OrderedDict((g, [0, 0, 0]) for g, _ in GROUPS)
    sim = [0, 0, 0]
    tcb = None
    for p in rs(src):
        f = os.path.relpath(p, src)
        c = classify(p)
        if f == "tcp/tcb.rs":
            tcb = c
        if SIM(f):
            dst = sim
        else:
            dst = groups[next(g for g, test in GROUPS if test(f))]
        for i in range(3):
            dst[i] += c[i]
    print("== the stack, rnet/src (code, comment lines, unit-test lines)")
    stack = [0, 0, 0]
    for g, v in groups.items():
        print(f"{g:34} {v[0]:6} {v[1]:6} {v[2]:6}")
        stack = [a + b for a, b in zip(stack, v)]
    print(f"{'stack without sim':34} {stack[0]:6} {stack[1]:6} {stack[2]:6}")
    print(f"{'sim (simulator, checker, scripts)':34} {sim[0]:6} {sim[1]:6} "
          f"{sim[2]:6}")
    print(f"{'  of which tcp/tcb.rs':34} {tcb[0]:6} {tcb[1]:6} {tcb[2]:6}")
    t = total(rs(os.path.join(RNET, "tests")))
    print(f"{'rnet/tests (integration tests)':34} {t[0]:6} {t[1]:6}")
    tests = sum(open(p, encoding="utf-8").read().count("#[test]")
                for p in rs(src) + rs(os.path.join(RNET, "tests"))
                + rs(os.path.join(RNET, "apps")))
    print(f"#[test] functions (src, tests, apps): {tests}")

    print("== the apps, rnet/apps (code, comment, unit-test lines)")
    apps = [0, 0, 0]
    for d in sorted(glob.glob(os.path.join(RNET, "apps", "*"))):
        v = total(rs(d))
        apps = [a + b for a, b in zip(apps, v)]
        print(f"{os.path.basename(d):34} {v[0]:6} {v[1]:6} {v[2]:6}")
    print(f"{'all apps':34} {apps[0]:6} {apps[1]:6} {apps[2]:6}")
    for name in ("fuzz", "xdp"):
        v = total(rs(os.path.join(RNET, name)))
        print(f"{'rnet/' + name:34} {v[0]:6} {v[1]:6} {v[2]:6}")

    print("== unsafe blocks in rnet/src (lines with `unsafe {`)")
    seen = 0
    for p in rs(src):
        n = sum("unsafe {" in line for line in open(p, encoding="utf-8"))
        s = sum("// SAFETY:" in line for line in open(p, encoding="utf-8"))
        if n or s:
            print(f"{os.path.relpath(p, RNET):34} {n:3} blocks {s:3} SAFETY")
            seen += n
    print(f"{'total':34} {seen:3} blocks")
    for d in ("apps", "tests"):
        n = sum("unsafe" in line for p in rs(os.path.join(RNET, d))
                for line in open(p, encoding="utf-8")
                if "deny(unsafe_code)" not in line)
        print(f"lines with `unsafe` in rnet/{d}: {n}")
    lib = open(os.path.join(src, "lib.rs"), encoding="utf-8").read()
    for attr in ("#![deny(unsafe_code)]", "#[allow(unsafe_code)]"):
        print(f"lib.rs has {attr}: {attr in lib}")

    print("== dependencies ([dependencies] of each Cargo.toml)")
    for toml in sorted(glob.glob(os.path.join(RNET, "**", "Cargo.toml"),
                                 recursive=True)):
        deps, on = [], False
        for line in open(toml, encoding="utf-8"):
            line = line.strip()
            if line.startswith("["):
                on = line == "[dependencies]"
            elif on and "=" in line and not line.startswith("#"):
                deps.append(line.split("=")[0].strip())
        print(f"{os.path.relpath(toml, RNET):34} {' '.join(deps) or '-'}")


if __name__ == "__main__":
    main()

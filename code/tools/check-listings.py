#!/usr/bin/env python3
"""Check that every code listing in the chapters matches the real file.

A listing is a fenced block whose previous non-blank line is the file name
in backticks followed by a colon, e.g.

    `rnet/src/tcp/rto.rs`:
    ```rust
    ...
    ```

The name is a path under code/ (rnet/src/tcp/rto.rs, ch05-udp/run.sh); as a
shorthand a path under code/rnet/src/ (tcp/rto.rs) is accepted too. Lines
that are only "...", "// ..." or "# ..." split the listing into pieces;
each piece must occur in the file, in order, line for line (trailing blanks
ignored, the piece's common indentation may be removed).

Usage: python3 code/tools/check-listings.py [chNN-*.md ...]
Exit status 1 if any listing does not match.
"""
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CODE = os.path.join(ROOT, "code")
ELLIPSIS = re.compile(r"^\s*(\.\.\.|//\s*\.\.\.|#\s*\.\.\.|/\*\s*\.\.\.\s*\*/)\s*$")
NAME = re.compile(r"^`([^`\s]+)`:\s*$")


def find(name):
    for base in (CODE, os.path.join(CODE, "rnet", "src"), os.path.join(CODE, "rnet")):
        p = os.path.join(base, name)
        if os.path.isfile(p):
            return p
    return None


def pieces(lines):
    cur = []
    for ln in lines:
        if ELLIPSIS.match(ln):
            if cur:
                yield cur
            cur = []
        else:
            cur.append(ln.rstrip())
    if cur:
        yield cur


def dedent_match(piece, file_lines, start):
    """Find piece in file_lines at or after start; allow a uniform indent."""
    n = len(piece)
    for i in range(start, len(file_lines) - n + 1):
        first = file_lines[i]
        if piece[0].strip() and piece[0].strip() not in first:
            continue
        indent = None
        ok = True
        for a, b in zip(piece, file_lines[i:i + n]):
            if not a.strip() and not b.strip():
                continue
            if indent is None:
                if not b.endswith(a) or b[:len(b) - len(a)].strip():
                    ok = False
                    break
                indent = b[:len(b) - len(a)]
            elif b != indent + a:
                ok = False
                break
        if ok:
            return i + n
    return -1


def check(md):
    bad = 0
    text = open(md).read().split("\n")
    i = 0
    prev = ""
    while i < len(text):
        line = text[i]
        if line.startswith("```"):
            j = i + 1
            while j < len(text) and not text[j].startswith("```"):
                j += 1
            m = NAME.match(prev)
            if m:
                path = find(m.group(1))
                where = f"{os.path.basename(md)}:{i + 1}"
                if path is None:
                    print(f"{where}: {m.group(1)}: no such file under code/")
                    bad += 1
                else:
                    fl = [x.rstrip() for x in open(path).read().split("\n")]
                    pos = 0
                    for k, pc in enumerate(pieces(text[i + 1:j])):
                        pos = dedent_match(pc, fl, pos)
                        if pos < 0:
                            print(f"{where}: {m.group(1)}: piece {k + 1} "
                                  f"(starting {pc[0].strip()[:50]!r}) not found in order")
                            bad += 1
                            break
            i = j + 1
            prev = ""
            continue
        if line.strip():
            prev = line
        i += 1
    return bad


def main():
    files = sys.argv[1:] or sorted(glob.glob(os.path.join(ROOT, "ch[0-9][0-9]-*.md")))
    bad = sum(check(f) for f in files)
    print(f"{len(files)} chapter(s), {bad} listing problem(s)")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()

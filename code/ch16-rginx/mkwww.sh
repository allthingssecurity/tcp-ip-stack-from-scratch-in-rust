#!/bin/sh
# Chapter 16: the site that rginx and nginx both serve, the same bytes for
# both: small.txt is the 13-byte body of chapters 13 and 14, index.html a
# small page, 16k.bin and 1m.bin pseudo-random (a fixed seed, so their
# sha256 is the same on every VM), and a file whose name needs escaping.
# Usage: sh mkwww.sh [DIR]     (default: www next to this script)
set -e
D=${1:-$(dirname "$0")/www}
mkdir -p "$D/sub"
printf 'hello, world\n' > "$D/small.txt"
python3 - "$D" <<'PY'
import random, sys
d = sys.argv[1]
r = random.Random(16)
for name, n in (("16k.bin", 16 * 1024), ("1m.bin", 1 << 20)):
    with open(f"{d}/{name}", "wb") as f:
        f.write(r.randbytes(n))
page = ("<!doctype html>\n<title>rginx</title>\n<p>"
        + "served from memory. " * 20 + "</p>\n")
open(f"{d}/index.html", "w").write(page)
open(f"{d}/sub/a b.txt", "w").write("a name with a space\n")
PY
cd "$D" && find . -type f -print0 | sort -z | xargs -0 sha256sum |
  sed 's/^\(.\{16\}\)[0-9a-f]*/\1/'

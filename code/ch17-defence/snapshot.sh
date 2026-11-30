#!/bin/sh
# Chapter 17: builds the campaign's binaries from a frozen copy of rnet
# in ~/ch17-snap, with the two Part I fixes this chapter made taken out
# again (icmp.rs's all-zero echo reply, arp.rs's group MAC), so that all
# three routes hunt the same bugs. Copies the binaries to ~/ch17-bin.
set -e
S=$HOME/ch17-snap
rm -rf "$S"; mkdir -p "$S" "$HOME/ch17-bin"
cp -r "$HOME/code/rnet" "$S/rnet"
rm -rf "$S/rnet/target" "$S/rnet/fuzz/target" "$S/rnet/fuzz/libfuzzer/target"
python3 - "$S/rnet/src" <<'PY'
import re, sys
d = sys.argv[1]
p = d + "/icmp.rs"; s = open(p).read()
s2 = re.sub(r"    let mut c = checksum::update\(hc, old, new\);\n.*?    put16\(msg, 2, c\);\n",
            "    put16(msg, 2, checksum::update(hc, old, new));\n", s, flags=re.S)
p2 = d + "/arp.rs"; a = open(p2).read()
a2 = re.sub(r"        // A host's address is never a group address\..*?        if mac\.is_multicast\(\) \{\n            return Vec::new\(\);\n        \}\n",
            "", a, flags=re.S)
assert s2 != s and a2 != a, "fixes not found"
open(p, "w").write(s2); open(p2, "w").write(a2)
print("reverted the icmp.rs and arp.rs fixes")
PY
cd "$S/rnet/fuzz"
NOCHECK=1 sh build.sh inline plain guard
sh libfuzzer/build.sh
for k in inline plain guard; do cp target/$k/release/rfuzz "$HOME/ch17-bin/rfuzz-$k"; done
cp libfuzzer/target/release/rnet-libfuzzer "$HOME/ch17-bin/"
sha256sum "$HOME"/ch17-bin/* | cut -c1-12,65-

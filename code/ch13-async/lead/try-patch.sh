#!/bin/sh
# Builds a copy of ~/code/rnet with rx-batch.patch applied, outside the
# shared tree, and runs txroom.sh against its rhttpd.
# Usage: sh try-patch.sh
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
COPY=$HOME/lead-rnet
rm -rf $COPY
cp -r $HERE/../../rnet $COPY
(cd $COPY && patch -p1 < $HERE/rx-batch.patch && cargo build -q --release -p rhttpd)
grep -n "pub const RX_BATCH" $COPY/src/run.rs
sudo ip link del tap0 2>/dev/null || true
BIN=$COPY/target/release sh $HERE/../txroom.sh

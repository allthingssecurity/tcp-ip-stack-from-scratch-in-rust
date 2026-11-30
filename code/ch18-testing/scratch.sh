#!/bin/sh
# A scratch copy of today's rnet with patches applied, built in release
# mode: for the proposed fixes in lead/ and for the code before an
# earlier chapter's fix (before/). Prints nothing but errors.
# Usage: sh scratch.sh NAME PATCH...     (the copy is ~/ch18-scratch/NAME)
set -eu
NAME=$1; shift
S=$HOME/ch18-scratch/$NAME
mkdir -p "$S"
rsync -a --delete --exclude target --exclude fuzz $HOME/code/rnet/ "$S/"
for p in "$@"; do patch -s -p1 -d "$S" < "$p"; done
(cd "$S" && cargo build -q --release -p rsim -p rdrill &&
  cargo test -q --release --no-run 2> /dev/null)

#!/bin/sh
# Chapter 18, everything (code/lab/record.sh saves each part):
#   sim.sh      seeded simulation, before and after the lead/ patches
#   before.sh   earlier chapters' war stories against the code before the fix
#   drill.sh    the scripts against rnet and the kernel
#   matrix.sh   the interop matrix
# Usage: ./run.sh [sim] [before] [drill] [matrix]   (all by default)
set -u
cd "$(dirname "$0")"
(cd ../rnet && cargo build -q --release)
for p in ${*:-sim before drill matrix}; do sh ./$p.sh; done

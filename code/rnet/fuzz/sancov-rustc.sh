#!/bin/sh
# RUSTC_WRAPPER: cargo runs "sancov-rustc.sh rustc ARGS..." for every
# crate. We add SanitizerCoverage to rnet and to the targets (where
# rnet's generic functions, such as Stack::receive, are compiled for the
# fuzzer's FrameQueue), and to nothing else: the fuzzer's own loop stays
# out of the coverage map. Stable cargo has no per-crate RUSTFLAGS; this
# is the stable way to get them. $SANCOV holds the flags (see build.sh).
case " $* " in
*" --crate-name rnet "* | *" --crate-name rnet_fuzz "*)
  exec "$@" $SANCOV ;;
esac
exec "$@"

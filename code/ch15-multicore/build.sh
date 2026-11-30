#!/bin/sh
# Chapter 15: build rnet, the XDP program and its loader (chapter 14's
# build), and chapter 14's UDP measuring tool. Needs
# code/lab/inside-xdp-setup.sh once per VM.
set -e
cd "$(dirname "$0")"
sh ../ch14-afxdp/build.sh
ls -l ../rnet/target/release/rhttpd ../rnet/target/release/rconn

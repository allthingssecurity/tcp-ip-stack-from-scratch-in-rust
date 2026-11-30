#!/bin/sh
# Chapter 17: after the TCP changes (SACK block check, SYN cookies on by
# default), the earlier chapters' runs whose output the TCP changes could
# touch, each into out/earlier/chNN.txt: chapters 6, 7, 9 and 10 whole;
# chapter 8 parts 1 to 3; chapter 11 part 2; chapter 12 parts 1, 2 and 7.
cd "$(dirname "$0")"
E=$PWD/out/earlier; mkdir -p $E
run() {  # run DIR [parts]
  d=$1; shift
  echo "== $d $*"
  (cd ../$d && sh run.sh "$@") > $E/$d.txt 2>&1
  echo "exit $?"
}
run ch06-handshake
run ch07-seq
run ch08-retransmit 1 2 3
run ch09-window
run ch10-close
run ch11-congestion 2
run ch12-sack 1 2 7
echo earlier done

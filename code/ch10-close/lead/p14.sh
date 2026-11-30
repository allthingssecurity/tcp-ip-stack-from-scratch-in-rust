#!/bin/sh
# usage: p14.sh BIN-DIR ROUNDS [parts]   ch10 run.sh parts 1 and 4, ROUNDS
# times each, against the rflow in BIN-DIR. One line per round: the gap
# between the kernel's handshake ACK and its 5 data bytes on tap0, what
# rnet sent first after the data, and the window of the ACK of the
# kernel's FIN (the line ch10 quotes as "win 2047").
BIN=$1; N=${2:-5}; PARTS=${3:-"1 4"}
cd $HOME/code/ch10-close
L="sh ../ch08-retransmit/lossy.sh"; REF="python3 ../ref-kernel/reftool.py"
O=$HOME/bisect/ch10ack/out; mkdir -p $O
sh ../lab/tap-up.sh >/dev/null; sudo ip neigh flush dev tap0
$L clear
summ() { # pcap port
  tcpdump -n -tt -S -r $1 2>/dev/null | awk -v P=10.0.0.2.$2 '
    function us(t) { return t * 1000000 }
    $3 != P && /Flags \[\.\], ack/ && / length 0/ && !hs { hs = $1; next }
    $3 != P && /Flags \[P\.\]/ && / length 5/ && !d { d = $1; next }
    $3 == P && d && !first { first = ($0 ~ /Flags \[\.\]/ && / length 0/) ? "PUREACK" : "piggyback"; next }
    $3 != P && /Flags \[F\.\]/ { fin = 1; next }
    $3 == P && fin && /Flags \[\.\]/ && !w { match($0, /win [0-9]+/); w = substr($0, RSTART, RLENGTH) }
    END { printf "gap %4d us  %-9s  ack-of-FIN %s\n", us(d) - us(hs), first, w }'
}
for part in $PARTS; do
  for r in $(seq $N); do
    sudo ip neigh flush dev tap0
    if [ $part = 1 ]; then
      $L out delay 50ms
      $BIN/rflow --states --linger 1 serve 5012 echo > $O/rnet.txt 2>&1 &
      PORT=5012; MODE="hold 0.5"
    else
      $L out delay 100ms; $L in delay 100ms
      $BIN/rflow --states --linger 1 serve 5016 holdecho 0.6 > $O/rnet.txt 2>&1 &
      PORT=5016; MODE="hold 0.5"
    fi
    RNET=$!; sleep 0.3
    sudo tcpdump --immediate-mode -U -B 32768 -n -tt -S -s 128 -i tap0 -w $O/p.pcap tcp 2>/dev/null & sleep 1
    $REF connect 10.0.0.2 $PORT $MODE > /dev/null 2>&1
    wait $RNET || true
    sleep 0.5; sudo pkill -INT -x tcpdump || true; sleep 0.5
    $L clear
    echo "part $part round $r: $(summ $O/p.pcap $PORT)"
  done
done

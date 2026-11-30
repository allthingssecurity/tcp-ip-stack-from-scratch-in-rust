#!/bin/sh
# Development helper: where do rnet's segments go missing at 0% netem
# loss? softnet drops, tap0 counters and the kernel's TCP counters around
# one 8-second rnet send. Usage: sh diag.sh [rnet --tcp options]
cd "$(dirname "$0")"
L="sh ../ch08-retransmit/lossy.sh"
sh ../lab/tap-up.sh > /dev/null
sudo ethtool -K tap0 gso off gro off
$L clear
$L in delay 20ms limit 10000
cat /proc/net/softnet_stat | awk '{print "softnet before", $1, $2, $3}'
ip -s link show tap0 | sed -n 3,6p
NSTAT_HISTORY=/tmp/diag.nstat nstat -n
python3 ktool.py sink 5001 &
sleep 0.3
../rnet/target/release/rnc -q --info --stats -t 8 --tcp send_buf=8388608${1:+,$1} 10.0.0.1 5001 2>&1 | grep -E "retrans|tx_no_room|tcp_tx|ip_tx"
wait
cat /proc/net/softnet_stat | awk '{print "softnet after ", $1, $2, $3}'
ip -s link show tap0 | sed -n 3,6p
NSTAT_HISTORY=/tmp/diag.nstat nstat | grep -E "Drop|Prune|Collapse|OFO|Backlog|InErrs|RcvQDrop|Listen" || true
$L show
$L clear

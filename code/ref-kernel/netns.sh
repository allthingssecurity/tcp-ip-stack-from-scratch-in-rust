# Sourced by the ref-*.sh scripts (run them with sudo).
# Two network namespaces joined by one veth pair, the kernel's stack on
# both ends:
#   a: 10.0.3.1 on va   (the client, the sender of bulk data)
#   b: 10.0.3.2 on vb   (the server, the receiver)
# Loss and delay sit on b's ingress (an ifb device), the place tc-netem(8)
# recommends for TCP tests; so a capture on va is the sender's view (every
# transmission, ACKs arriving one RTT later) and a capture on ifb0 is what
# survived netem, as b's stack receives it.
set -e
A=10.0.3.1
B=10.0.3.2
HERE=$(cd "$(dirname "$0")" && pwd)
TOOL="python3 $HERE/reftool.py"
OUT=${OUT:-/tmp/ref}
mkdir -p "$OUT"
CAPS=

say() { echo; echo "\$ $*"; }      # show a command, then run it
run() { say "$@"; "$@"; }

ns_down() {
  for n in a b; do ip netns del $n 2>/dev/null || true; done
}

ns_up() {
  ns_down
  modprobe ifb numifbs=0
  ip netns add a
  ip netns add b
  for n in a b; do
    ip netns exec $n sysctl -qw net.ipv6.conf.all.disable_ipv6=1
    ip netns exec $n sysctl -qw net.ipv6.conf.default.disable_ipv6=1
    # Every run starts from the defaults, not from cached ssthresh/RTT.
    ip netns exec $n sysctl -qw net.ipv4.tcp_no_metrics_save=1
  done
  ip link add va netns a type veth peer name vb netns b
  ip -n a addr add $A/24 dev va
  ip -n b addr add $B/24 dev vb
  for n in a b; do ip -n $n link set lo up; done
  ip -n a link set va up
  ip -n b link set vb up
  # No checksum offload, TSO, GSO or GRO: one segment in the capture is one
  # segment on a wire, with a real checksum, as rnet sends them.
  ip netns exec a ethtool -K va tx off tso off gso off gro off >/dev/null
  ip netns exec b ethtool -K vb tx off tso off gso off gro off >/dev/null
  # Resolve ARP now so captures start with TCP.
  ip netns exec a ping -c 1 -q $B >/dev/null
  nstat_reset
}

# netem_in ARGS: netem on everything b receives (a -> b direction).
netem_in() {
  ip -n b link add ifb0 type ifb
  ip netns exec b ethtool -K ifb0 tso off gso off gro off 2>/dev/null || true
  ip -n b link set ifb0 up
  tc -n b qdisc add dev vb handle ffff: ingress
  tc -n b filter add dev vb parent ffff: matchall \
    action mirred egress redirect dev ifb0
  tc -n b qdisc add dev ifb0 root netem "$@"
  say tc -n b qdisc show dev ifb0
  tc -n b qdisc show dev ifb0
}

netem_stats() {
  say tc -n b -s qdisc show dev ifb0
  tc -n b -s qdisc show dev ifb0
}

# cap NAME NS DEV SNAPLEN FILTER...: start tcpdump in the background.
cap() {
  name=$1 ns=$2 dev=$3 snap=$4
  shift 4
  ip netns exec "$ns" tcpdump -n -U -s "$snap" -i "$dev" \
    -w "$OUT/$name.pcap" "$@" 2>"$OUT/$name.err" &
  CAPS="$CAPS $!"
  sleep 1
}

cap_stop() {
  sleep 1
  for p in $CAPS; do kill -INT "$p" 2>/dev/null || true; done
  for p in $CAPS; do wait "$p" 2>/dev/null || true; done
  CAPS=
  chmod 644 "$OUT"/*.pcap
}

# show NAME [tcpdump args]: the capture as text, the book's house form.
show() {
  name=$1
  shift
  say tcpdump -n -tt -r "$name.pcap" "$@"
  tcpdump -n -tt -r "$OUT/$name.pcap" "$@" 2>/dev/null
  grep -h "packets" "$OUT/$name.err" | sed "s/^/  (tcpdump) /" || true
}

nstat_reset() {
  for n in a b; do
    NSTAT_HISTORY=$OUT/nstat-$n ip netns exec $n nstat -n
  done
}

nstat_show() {
  for n in "$@"; do
    say ip netns exec $n nstat "(counters changed since the start)"
    NSTAT_HISTORY=$OUT/nstat-$n ip netns exec $n nstat
  done
}

ss_both() {
  for n in a b; do
    say ip netns exec $n ss -tino
    ip netns exec $n ss -tino
  done
}

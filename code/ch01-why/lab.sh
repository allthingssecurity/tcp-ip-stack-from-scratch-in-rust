# Sourced by run.sh, cost.sh and path.sh (run them with sudo).
# nginx listens in the root namespace on 10.0.9.1; the client (curl, wrk)
# runs in namespace c on 10.0.9.2, so every packet crosses a veth pair and
# the kernel's whole stack, twice. Offloads stay as the kernel sets them.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=/tmp/ch01
SRV=10.0.9.1
say() { echo; echo "\$ $*"; }

up() {
  down
  mkdir -p $OUT/www
  cp /var/www/html/index.nginx-debian.html $OUT/www/index.html
  head -c 4000000 /dev/zero > $OUT/www/4m.bin
  ip netns add c
  ip netns exec c sysctl -qw net.ipv6.conf.all.disable_ipv6=1
  ip netns exec c sysctl -qw net.ipv6.conf.default.disable_ipv6=1
  sysctl -qw net.ipv4.tcp_no_metrics_save=1
  ip link add vr type veth peer name vc netns c
  sysctl -qw net.ipv6.conf.vr.disable_ipv6=1
  ip addr add $SRV/24 dev vr
  ip link set vr up
  ip -n c addr add 10.0.9.2/24 dev vc
  ip -n c link set vc up
  ip -n c link set lo up
  nginx -c $HERE/nginx.conf
  ip netns exec c ping -c 1 -q $SRV >/dev/null
}

down() {
  [ -f $OUT/nginx.pid ] && kill "$(cat $OUT/nginx.pid)" 2>/dev/null || true
  sleep 0.3
  ip netns del c 2>/dev/null || true
  ip link del vr 2>/dev/null || true
}

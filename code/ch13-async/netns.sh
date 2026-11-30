#!/bin/sh
# The kernel's stack as the server, for the comparison with rnet: network
# namespace k13, reached from the VM through a veth pair, as rnet is
# reached through tap0. Clients on the VM talk to 10.0.1.2 (the kernel in
# k13) or 10.0.0.2 (rnet); either way the client's own stack is the VM's
# kernel and the server's stack is on the far side of a virtual link.
# Usage: sh netns.sh up | down | exec CMD...  (exec runs CMD in k13 as you)
set -e
case ${1:-up} in
up)
  ip netns list | grep -q "^k13" || sudo ip netns add k13
  ip link show vk0 >/dev/null 2>&1 || {
    sudo ip link add vk0 type veth peer name vk1
    sudo ip link set vk1 netns k13
  }
  sudo sysctl -qw net.ipv6.conf.vk0.disable_ipv6=1
  sudo ip addr replace 10.0.1.1/24 dev vk0
  sudo ip link set vk0 up
  sudo ip netns exec k13 sh -ec '
    sysctl -qw net.ipv6.conf.vk1.disable_ipv6=1
    # Port 80 without root, as rnet has it (the rule is per namespace).
    sysctl -qw net.ipv4.ip_unprivileged_port_start=0
    ip addr replace 10.0.1.2/24 dev vk1
    ip link set vk1 up
    ip link set lo up'
  ip -4 addr show vk0 | grep inet
  sudo ip netns exec k13 ip -4 addr show vk1 | grep inet ;;
down)
  sudo ip link del vk0 2>/dev/null || true
  sudo ip netns del k13 2>/dev/null || true ;;
exec)
  shift
  exec sudo ip netns exec k13 setpriv --reuid="$(id -u)" \
    --regid="$(id -g)" --init-groups "$@" ;;
esac

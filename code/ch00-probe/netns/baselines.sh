#!/bin/sh
# Probe item 6: the kernel's stack measured with the tools later chapters
# use: ss -ti on a curl to nginx, netem loss on a veth, iperf3 between
# two namespaces.
cd "$(dirname "$0")"
echo "== ss -ti during curl to localhost nginx"
sudo systemctl start nginx
head -c 50000000 /dev/zero | sudo tee /var/www/html/50m.bin >/dev/null
curl -s --limit-rate 5M -o /dev/null http://127.0.0.1/50m.bin &
sleep 2
ss -tin state established '( sport = :80 )'
wait
curl -s -o /dev/null -w 'full speed: %{size_download} bytes in %{time_total} s\n' \
  http://127.0.0.1/50m.bin
sudo rm /var/www/html/50m.bin; sudo systemctl stop nginx

for n in a b; do sudo ip netns del $n 2>/dev/null; done
sudo ip netns add a; sudo ip netns add b
sudo ip link add va netns a type veth peer name vb netns b
sudo ip -n a addr add 10.0.3.1/24 dev va; sudo ip -n a link set va up
sudo ip -n b addr add 10.0.3.2/24 dev vb; sudo ip -n b link set vb up
sudo ip -n a link set lo up; sudo ip -n b link set lo up
sudo ip netns exec b iperf3 -s -D -1 >/dev/null
sleep 1
echo "== iperf3 a -> b over veth, 5 s, no loss"
sudo ip netns exec a iperf3 -c 10.0.3.2 -t 5 | grep -E "sender|receiver"
echo "== netem loss 1% delay 10ms on va"
sudo ip netns exec a tc qdisc add dev va root netem loss 1% delay 10ms
sudo ip netns exec a tc -s qdisc show dev va | head -3
sudo ip netns exec a ping -c 5 -i 0.2 10.0.3.2 | tail -2
sudo ip netns exec b iperf3 -s -D -1 >/dev/null
sleep 1
echo "== iperf3 a -> b, 5 s, with netem"
sudo ip netns exec a iperf3 -c 10.0.3.2 -t 5 | grep -E "sender|receiver"
sudo ip netns exec a tc -s qdisc show dev va | head -3
for n in a b; do sudo ip netns del $n; done

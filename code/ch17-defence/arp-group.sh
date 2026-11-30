#!/bin/sh
# Chapter 17: what Linux does with an ARP packet whose sender MAC is a
# group address (the bug the fuzzer found in rnet in its first second).
# On tap0, "10.0.0.9" asks who has 10.0.0.1, giving ff:ff:ff:ff:ff:ff
# (then 01:00:5e:00:00:01) as its MAC; the kernel then pings 10.0.0.9.
# The capture shows which destination MAC the kernel's echo requests get.
cd "$(dirname "$0")"
mkdir -p out
sh ../lab/tap-up.sh >/dev/null
sudo ip neigh flush dev tap0
sudo tcpdump -n -e -tt -i tap0 -w out/ch17-arp-group.pcap 2>/dev/null &
sleep 1
for mac in ff:ff:ff:ff:ff:ff 01:00:5e:00:00:01; do
  # Attach to tap0 (the user owns it), write the request, and stay
  # attached for 3 s so the device has carrier while the kernel answers.
  python3 -c '
import fcntl, os, struct, sys, time
mac = bytes(int(x, 16) for x in sys.argv[1].split(":"))
fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", b"tap0", 0x0002 | 0x1000))
arp = struct.pack("!HHBBH6s4s6s4s", 1, 0x0800, 6, 4, 1, mac,
                  bytes([10, 0, 0, 9]), bytes(6), bytes([10, 0, 0, 1]))
frame = b"\xff" * 6 + mac + b"\x08\x06" + arp
os.write(fd, frame + bytes(60 - len(frame)))
time.sleep(3)
' "$mac" &
  sleep 0.5
  echo "-- sender MAC $mac: ip neigh"
  ip neigh show 10.0.0.9 dev tap0
  ping -c 1 -W 1 10.0.0.9 >/dev/null
  wait $!
  sudo ip neigh flush dev tap0
done
sleep 1
sudo pkill tcpdump
sleep 1
tcpdump -n -e -r out/ch17-arp-group.pcap 2>/dev/null

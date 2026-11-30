#!/bin/sh
# Chapter 17: does Linux accept an all-zero echo reply whose checksum is
# 0x0000 (what rnet's RFC 1624 update produced) or 0xffff (what a full
# recomputation gives)? Each is written into tap0 from 10.0.0.9; the
# kernel's IcmpInCsumErrors counter says which it rejected.
cd "$(dirname "$0")"
sh ../lab/tap-up.sh >/dev/null
for ck in 0000 ffff; do
  before=$(nstat -az IcmpInCsumErrors | awk '/IcmpInCsumErrors/ {print $2}')
  python3 -c '
import fcntl, os, struct, sys, time
ck = int(sys.argv[1], 16)
fd = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(fd, 0x400454ca, struct.pack("16sH", b"tap0", 0x0002 | 0x1000))
icmp = struct.pack("!BBHHH", 0, 0, ck, 0, 0) + bytes(59)
ip = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 1, 0,
               64, 1, 0, bytes([10, 0, 0, 9]), bytes([10, 0, 0, 1])))
s = sum(struct.unpack("!10H", ip))
s = (s & 0xffff) + (s >> 16); s = (s & 0xffff) + (s >> 16)
ip[10:12] = struct.pack("!H", ~s & 0xffff)
us = bytes([2, 0, 0, 0, 0, 9])
mac = open("/sys/class/net/tap0/address").read().strip()
kernel = bytes.fromhex(mac.replace(":", ""))
os.write(fd, kernel + us + b"\x08\x00" + bytes(ip) + icmp)
time.sleep(0.5)
' "$ck"
  after=$(nstat -az IcmpInCsumErrors | awk '/IcmpInCsumErrors/ {print $2}')
  echo "checksum 0x$ck: IcmpInCsumErrors $before -> $after"
done

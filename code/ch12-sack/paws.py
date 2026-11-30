#!/usr/bin/env python3
"""PAWS on the wire: replay an old segment with a sequence number that is
in the receiver's window again, as an old duplicate would be after the
sequence numbers wrapped. Run as root (AF_PACKET).

  paws.py IFACE HOST PORT

Connects to HOST:PORT through IFACE and sends three 100-byte writes, "A",
"B" and "C" repeated, one second apart. Between "B" and "C" it sends again
the frame that carried "A", with the sequence number "C" will have (and
the checksum fixed): only its timestamp, if there is one, shows that it is
old. The receiver should print AAA..BBB..CCC.. ; one that takes the replay
gets AAA..BBB..AAA.. and then drops the real "C" as a duplicate.
"""
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def tcp_fields(frame):
    """(ip header offset, tcp offset, seq, payload) of an IPv4/TCP frame."""
    ihl = (frame[14] & 0x0F) * 4
    t = 14 + ihl
    seq = struct.unpack("!I", frame[t + 4:t + 8])[0]
    doff = (frame[t + 12] >> 4) * 4
    return 14, t, seq, frame[t + doff:]


def options(frame):
    _, t, _, _ = tcp_fields(frame)
    doff = (frame[t + 12] >> 4) * 4
    o, i, ts = frame[t + 20:t + doff], 0, None
    while i < len(o):
        if o[i] == 0:
            break
        if o[i] == 1:
            i += 1
            continue
        if i + 1 >= len(o) or o[i + 1] < 2:
            break
        if o[i] == 8 and o[i + 1] == 10:
            ts = struct.unpack("!II", o[i + 2:i + 10])
        i += o[i + 1]
    return ts


def rewrite_seq(frame, seq):
    f = bytearray(frame)
    ip, t, _, _ = tcp_fields(f)
    struct.pack_into("!I", f, t + 4, seq)
    struct.pack_into("!H", f, t + 16, 0)
    src, dst = bytes(f[ip + 12:ip + 16]), bytes(f[ip + 16:ip + 20])
    seg = bytes(f[t:])
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(seg))
    struct.pack_into("!H", f, t + 16, csum(pseudo + seg))
    return bytes(f)


def main():
    iface, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                        socket.htons(ETH_P_ALL))
    raw.bind((iface, 0))
    raw.settimeout(2)
    s = socket.create_connection((host, port))
    lport = s.getsockname()[1]
    s.sendall(b"A" * 100)
    # Our own frame carrying "A", as it left.
    saved = None
    while saved is None:
        f = raw.recv(65535)
        if len(f) < 54 or f[12:14] != b"\x08\x00" or f[23] != 6:
            continue
        _, t, seq, data = tcp_fields(f)
        sport = struct.unpack("!H", f[t:t + 2])[0]
        if sport == lport and data[:1] == b"A":
            saved = f
    _, _, seq_a, _ = tcp_fields(saved)
    print(f"saved the frame of A: seq {seq_a}, TS {options(saved)}",
          flush=True)
    time.sleep(1)
    s.sendall(b"B" * 100)
    time.sleep(1)
    replay = rewrite_seq(saved, (seq_a + 200) & 0xFFFFFFFF)
    raw.send(replay)
    print(f"replayed it with seq {(seq_a + 200) & 0xFFFFFFFF}", flush=True)
    time.sleep(1)
    s.sendall(b"C" * 100)
    time.sleep(1)
    s.shutdown(socket.SHUT_WR)
    s.settimeout(5)
    try:
        while s.recv(4096):
            pass
    except OSError:
        pass
    s.close()


main()

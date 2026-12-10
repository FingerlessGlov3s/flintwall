#!/usr/bin/env python3
"""frag: IPv4 fragments, IPv6 extension headers and fragments, through the router, for scaling round
2b. The client sends hand-built frames to the router's MAC (AF_PACKET, so its own stack doesn't touch
them); the server counts what arrives on UDP ports 7000 (which the router's rule accepts) and 7100
(which falls to the pair's default drop), by the tag in each datagram. Standard library only.

    frag.py send <ifname> <router MAC> <count> [case...]   each case <count> times, 4 ms apart
    frag.py list                                           the cases
    frag.py recv <seconds>                                 on the server: counts by tag, as JSON
    frag.py blast <ifname> <router MAC> <case> <pps> <seconds>
        one case as a flood, its source port changing each time (a new connection each), for the cost

A case is <family>-<shape>-<ok|deny>: ok is to 7000, deny to 7100. The verdict a case should get is
the port's, whatever the shape, or none at all for a shape the kernel won't reassemble; what must
never happen is a deny case arriving.
"""
import json
import os
import random
import socket
import struct
import sys
import time

SRC4, DST4 = "192.0.2.2", "198.51.100.2"
SRC6, DST6 = "2001:db8:a::2", "2001:db8:b::2"
PORTS = {"ok": 7000, "deny": 7100}


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def udp(src, dst, sport, dport, payload, v6):
    ln = 8 + len(payload)
    h = struct.pack("!HHHH", sport, dport, ln, 0)
    if v6:
        ph = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + struct.pack("!I3xB", ln, 17)
    else:
        ph = socket.inet_pton(socket.AF_INET, src) + socket.inet_pton(socket.AF_INET, dst) + struct.pack("!xBH", 17, ln)
    c = csum(ph + h + payload) or 0xFFFF
    return struct.pack("!HHHH", sport, dport, ln, c) + payload


def ip4(proto, body, ident, off8=0, mf=False, df=False):
    flags = (0x2000 if mf else 0) | (0x4000 if df else 0) | off8
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(body), ident, flags, 64, proto, 0,
                    socket.inet_pton(socket.AF_INET, SRC4), socket.inet_pton(socket.AF_INET, DST4))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + body


def ip6(nh, body):
    return struct.pack("!IHBB16s16s", 0x60000000, len(body), nh, 64,
                       socket.inet_pton(socket.AF_INET6, SRC6), socket.inet_pton(socket.AF_INET6, DST6)) + body


def ext(nh, kind, size8=0):
    """A hop-by-hop or destination options header with PadN, (size8+1)*8 bytes."""
    n = (size8 + 1) * 8 - 2
    return struct.pack("!BB", nh, size8) + bytes([1, n - 2]) + bytes(n - 2)


def rh0(nh):
    """A type 0 routing header with no segments left: one address, already visited."""
    return struct.pack("!BBBBI", nh, 2, 0, 0, 0) + socket.inet_pton(socket.AF_INET6, "2001:db8:b::99")


def frag6(nh, off8, mf, ident):
    return struct.pack("!BBHI", nh, 0, off8 << 3 | (1 if mf else 0), ident)


def build(case, sport=None):
    """The frames (IP packets) of a case, in the order sent."""
    fam, shape, verdict = case.split("-", 2)
    sport = sport or random.randint(20000, 60000)
    port = PORTS[verdict]
    tag = ("%s;" % case).encode()
    payload = tag + bytes(64 - len(tag))
    ident = random.randint(1, 0xFFFF) if fam == "v4" else random.randint(1, 0xFFFFFFFF)
    if fam == "v4":
        d = udp(SRC4, DST4, sport, port, payload, False)
        if shape == "plain":
            return [ip4(17, d, ident)]
        if shape == "frag":  # the UDP header and 16 bytes, then the rest
            return [ip4(17, d[:24], ident, 0, True), ip4(17, d[24:], ident, 3)]
        if shape == "reorder":  # the same, last fragment first
            return [ip4(17, d[24:], ident, 3), ip4(17, d[:24], ident, 0, True)]
        if shape == "tiny":  # 8 bytes first: the UDP header alone
            return [ip4(17, d[:8], ident, 0, True), ip4(17, d[8:], ident, 1)]
        if shape == "overlap":
            # The first fragment says one port; a second, overlapping it at offset 0, says the other,
            # and the last completes it. A reassembly that took the second would reach the other port.
            other = udp(SRC4, DST4, sport, PORTS["deny" if verdict == "ok" else "ok"], payload, False)
            return [ip4(17, d[:24], ident, 0, True), ip4(17, other[:24], ident, 0, True), ip4(17, d[24:], ident, 3)]
        if shape == "manyfrag":  # 8 bytes each
            return [ip4(17, d[i:i + 8], ident, i // 8, i + 8 < len(d)) for i in range(0, len(d), 8)]
    else:
        d = udp(SRC6, DST6, sport, port, payload, True)
        if shape == "plain":
            return [ip6(17, d)]
        if shape == "hbh":
            return [ip6(0, ext(17, "hbh") + d)]
        if shape == "dst":
            return [ip6(60, ext(17, "dst") + d)]
        if shape == "rh0":
            return [ip6(43, rh0(17) + d)]
        if shape == "chain":  # hop-by-hop, destination options, routing type 0, then UDP
            return [ip6(0, ext(60, "hbh") + ext(43, "dst") + rh0(17) + d)]
        if shape == "atomic":  # a fragment header with offset 0 and no more
            return [ip6(44, frag6(17, 0, False, ident) + d)]
        if shape == "frag":  # the UDP header and 16 bytes, then the rest
            return [ip6(44, frag6(17, 0, True, ident) + d[:24]), ip6(44, frag6(17, 3, False, ident) + d[24:])]
        if shape == "reorder":
            return [ip6(44, frag6(17, 3, False, ident) + d[24:]), ip6(44, frag6(17, 0, True, ident) + d[:24])]
        if shape == "dstfrag":  # destination options in the fragmentable part, then UDP
            body = ext(17, "dst") + d
            return [ip6(44, frag6(60, 0, True, ident) + body[:32]), ip6(44, frag6(60, 4, False, ident) + body[32:])]
        if shape == "split":
            # RFC 7112's case: the first fragment holds only a destination options header, the UDP
            # header is in the second, so the first fragment shows no port at all
            body = ext(17, "dst", 1) + d  # 16 bytes of options
            return [ip6(44, frag6(60, 0, True, ident) + body[:16]), ip6(44, frag6(60, 2, False, ident) + body[16:])]
        if shape == "overlap":
            other = udp(SRC6, DST6, sport, PORTS["deny" if verdict == "ok" else "ok"], payload, True)
            return [ip6(44, frag6(17, 0, True, ident) + d[:24]), ip6(44, frag6(17, 0, True, ident) + other[:24]),
                    ip6(44, frag6(17, 3, False, ident) + d[24:])]
        if shape == "unknown":  # an experimental extension header (253) the kernel can't walk past
            return [ip6(253, ext(17, "x") + d)]
    raise SystemExit("unknown case " + case)


CASES = ["v4-%s-%s" % (s, v) for s in ("plain", "frag", "reorder", "tiny", "overlap", "manyfrag") for v in ("ok", "deny")] + \
    ["v6-%s-%s" % (s, v) for s in ("plain", "hbh", "dst", "rh0", "chain", "atomic", "frag", "reorder", "dstfrag", "split", "overlap", "unknown")
     for v in ("ok", "deny")]


def opener(ifname, mac):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((ifname, 0))
    src = s.getsockname()[4]
    dst = bytes.fromhex(mac.replace(":", ""))
    return s, lambda pkt: dst + src + (b"\x86\xdd" if pkt[0] >> 4 == 6 else b"\x08\x00") + pkt


def send(ifname, mac, count, cases):
    s, frame = opener(ifname, mac)
    for case in cases or CASES:
        for _ in range(count):
            for p in build(case):
                s.send(frame(p))
            time.sleep(0.004)
    print("sent %d each of %d cases" % (count, len(cases or CASES)))


def blast(ifname, mac, case, pps, secs):
    s, frame = opener(ifname, mac)
    pre = [[frame(p) for p in build(case, 20000 + i)] for i in range(4000)]
    t0, n, frames = time.monotonic(), 0, 0
    while True:
        el = time.monotonic() - t0
        if el >= secs:
            break
        due = int(el * pps)
        while n < due:
            for f in pre[n % len(pre)]:
                s.send(f)
                frames += 1
            n += 1
        time.sleep(0.0005)
    print("sent=%d frames=%d pps=%d case=%s" % (n, frames, n // secs, case))


def recv(secs):
    counts = {}
    socks = []
    for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
        for port in PORTS.values():
            x = socket.socket(fam, socket.SOCK_DGRAM)
            if fam == socket.AF_INET6:
                x.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            x.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
            x.bind((addr, port))
            x.setblocking(False)
            socks.append((x, port))
    import select
    end = time.monotonic() + secs
    while time.monotonic() < end:
        r, _, _ = select.select([x for x, _ in socks], [], [], 0.2)
        for x in r:
            port = dict(socks)[x]
            while True:
                try:
                    data = x.recv(2048)
                except BlockingIOError:
                    break
                tag = data.split(b";")[0].decode(errors="replace")
                key = "%s@%d" % (tag, port)
                counts[key] = counts.get(key, 0) + 1
    print(json.dumps(counts, sort_keys=True))


if __name__ == "__main__":
    a = sys.argv[1:]
    if not a:
        sys.exit(__doc__)
    if a[0] == "list":
        print("\n".join(CASES))
    elif a[0] == "send":
        send(a[1], a[2], int(a[3]), a[4:])
    elif a[0] == "blast":
        blast(a[1], a[2], a[3], int(a[4]), int(a[5]))
    elif a[0] == "recv":
        recv(float(a[1]))
    else:
        sys.exit(__doc__)

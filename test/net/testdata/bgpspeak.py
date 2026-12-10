#!/usr/bin/python3
# A minimal BGP speaker for the lab's read-back tests: it listens on one address, answers the box's OPEN, and then
# either announces routes whose AS_PATH carries an AS_SET (mode asset), or stops reading its socket (mode sink), so the
# box's send queue to it grows. Not a router: no decision process, no timers beyond keepalives.
import socket, struct, sys, threading, time, ipaddress

mode, addr, my_as, box_as, rid = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), sys.argv[5]
MARK = b"\xff" * 16


def msg(t, body=b""):
    return MARK + struct.pack("!HB", 19 + len(body), t) + body


def open_msg(afi):
    caps = struct.pack("!BBHBB", 1, 4, afi, 0, 1) + struct.pack("!BBI", 65, 4, my_as)
    opt = struct.pack("!BB", 2, len(caps)) + caps
    return msg(1, struct.pack("!BHH4sB", 4, my_as if my_as < 65536 else 23456, 90, socket.inet_aton(rid), len(opt)) + opt)


def attr(flags, code, val):
    return struct.pack("!BBB", flags, code, len(val)) + val


def nlri(prefix):
    n = ipaddress.ip_network(prefix)
    return bytes([n.prefixlen]) + n.network_address.packed[: (n.prefixlen + 7) // 8]


def aspath(segs):
    out = b""
    for t, asns in segs:
        out += struct.pack("!BB", t, len(asns)) + b"".join(struct.pack("!I", a) for a in asns)
    return attr(0x40, 2, out)


def update4(prefix, segs, nh):
    attrs = attr(0x40, 1, b"\x00") + aspath(segs) + attr(0x40, 3, socket.inet_aton(nh))
    return msg(2, struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs + nlri(prefix))


def update6(prefix, segs, nh):
    mp = struct.pack("!HBB", 2, 1, 16) + socket.inet_pton(socket.AF_INET6, nh) + b"\x00" + nlri(prefix)
    attrs = attr(0x40, 1, b"\x00") + aspath(segs) + attr(0x80, 14, mp)
    return msg(2, struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs)


def readn(c, n):
    b = b""
    while len(b) < n:
        d = c.recv(n - len(b))
        if not d:
            raise EOFError
        b += d
    return b


def readmsg(c):
    h = readn(c, 19)
    return h[18], readn(c, struct.unpack("!H", h[16:18])[0] - 19)


def serve(c, v6):
    try:
        readmsg(c)
        if mode == "badas":
            # OPEN, then a NOTIFICATION for a bad peer AS (error 2, subcode 2): the box's session ends with an error.
            c.sendall(open_msg(2 if v6 else 1) + msg(3, bytes([2, 2])))
            time.sleep(2)
            c.close()
            return
        c.sendall(open_msg(2 if v6 else 1) + msg(4))
        readmsg(c)
        if mode == "asset":
            # a route with an AS_SET in its path, and a plain route as the control
            if v6:
                c.sendall(update6("2001:db8:300::/48", [(2, [my_as]), (1, [64496, 64497])], addr) + update6("2001:db8:301::/48", [(2, [my_as])], addr))
            else:
                c.sendall(update4("192.0.2.0/24", [(2, [my_as]), (1, [64496, 64497])], addr) + update4("198.51.100.0/24", [(2, [my_as])], addr))
        if mode == "sink":
            return sink(c)
        while True:
            c.settimeout(30)
            try:
                readmsg(c)
            except socket.timeout:
                pass
            c.sendall(msg(4))
    except Exception as e:
        print("session ended:", e, flush=True)


def sink(c):
    # Never read again. Keepalives go out so the box's hold timer does not end the session.
    while True:
        time.sleep(10)
        c.sendall(msg(4))


v6 = ":" in addr
s = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
if mode == "sink":
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
s.bind((addr, 179))
s.listen(1)
print("listening", flush=True)
while True:
    c, _ = s.accept()
    threading.Thread(target=serve, args=(c, v6), daemon=True).start()

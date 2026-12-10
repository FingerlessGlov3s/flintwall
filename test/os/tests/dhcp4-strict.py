#!/usr/bin/env python3
"""A small DHCPv4 server that answers a DHCPREQUEST by the state RFC 2131 4.3.2 says the request is in,
and a client that probes it. For OS test 78 (A-5380, A-5471). Lab use only: no relay, one subnet.

  dhcp4-strict.py serve <dev> <server-addr> <first> <last> <lease-seconds> <log>
  dhcp4-strict.py probe <dev> <wrong-network-addr>

SIGUSR1 makes the server forget every lease (logged as FORGET), so the next renewal of one is NAKed: the
test's way to have a Renew refused (A-5481).

The server's answer to a DHCPREQUEST (4.3.2, as an authoritative server for its subnet):
  SELECTING    server id present, ciaddr 0, requested address set: ACK when the server id is its own and the
               address is the one it offered this client; silent when the id is another server's; NAK otherwise
  INIT-REBOOT  no server id, requested address set, ciaddr 0: NAK when the address is wrong for the network
               or is not this client's lease; ACK when it is; silent when it has no record of the client
  RENEWING     no server id, no requested address, ciaddr set, unicast to it
  REBINDING    the same, broadcast: ACK when ciaddr is this client's lease, NAK otherwise
  none         anything else, among them a request with no ciaddr, no requested address and no server id,
               which is valid in no state (what the real line's Renew sent): NAK
Every request is logged as one line: REQUEST <mac> state=<state> dst=<broadcast|unicast> ciaddr=<a>
requested=<a|-> server-id=<a|-> answer=<ACK|NAK|silent>.

The probe is a client of its own (run it in a network namespace on the same segment). It takes a lease,
then sends a request of each shape and prints one line per answer, so the server's NAK is seen to
happen: PROBE <shape> answer=<ACK|NAK|none>.
"""
import ipaddress
import os
import random
import select
import signal
import socket
import struct
import subprocess
import sys
import time

MAGIC = b"\x63\x82\x53\x63"
DISCOVER, OFFER, REQUEST, DECLINE, ACK, NAK, RELEASE, INFORM = 1, 2, 3, 4, 5, 6, 7, 8
NAMES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM"}
SO_BINDTODEVICE = 25
IP_PKTINFO = 8


def parse(data):
    if len(data) < 240 or data[236:240] != MAGIC:
        return None
    op, htype, hlen = data[0], data[1], data[2]
    xid = data[4:8]
    flags = data[10:12]
    ciaddr, yiaddr = socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20])
    chaddr = data[28:28 + hlen]
    opts, i = {}, 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1
            continue
        if i + 1 >= len(data):
            break
        n = data[i + 1]
        opts[code] = data[i + 2:i + 2 + n]
        i += 2 + n
    return {"op": op, "htype": htype, "xid": xid, "flags": flags, "ciaddr": ciaddr, "yiaddr": yiaddr, "chaddr": chaddr, "opts": opts}


def build(op, xid, chaddr, ciaddr="0.0.0.0", yiaddr="0.0.0.0", flags=b"\x00\x00", opts=()):
    b = struct.pack("!BBBB", op, 1, len(chaddr), 0) + xid + b"\x00\x00" + flags
    b += socket.inet_aton(ciaddr) + socket.inet_aton(yiaddr) + b"\x00" * 8
    b += chaddr + b"\x00" * (16 - len(chaddr)) + b"\x00" * 192 + MAGIC
    for code, val in opts:
        b += bytes([code, len(val)]) + val
    return b + b"\xff" + b"\x00" * max(0, 300 - len(b) - 1)


def a2s(b):
    return socket.inet_ntoa(b) if b is not None and len(b) == 4 else None


def mac(b):
    return ":".join("%02x" % x for x in b)


def sock(dev, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.setsockopt(socket.SOL_SOCKET, SO_BINDTODEVICE, dev.encode())
    s.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
    s.bind(("0.0.0.0", port))
    return s


def serve(dev, server, first, last, lease_s, logpath):
    net = ipaddress.ip_network(server + "/24", strict=False)
    pool = [str(ipaddress.ip_address(a)) for a in range(int(ipaddress.ip_address(first)), int(ipaddress.ip_address(last)) + 1)]
    leases, offers = {}, {}  # mac -> address
    s = sock(dev, 67)
    log = open(logpath, "a", buffering=1)
    sid = socket.inet_aton(server)
    mask = socket.inet_aton(str(net.netmask))
    times = struct.pack("!I", lease_s), struct.pack("!I", lease_s // 2), struct.pack("!I", lease_s * 7 // 8)

    def forget(*_):
        leases.clear()
        offers.clear()
        log.write("FORGET all leases\n")

    signal.signal(signal.SIGUSR1, forget)

    def reply(kind, m, yiaddr, to_bcast, to):
        o = [(53, bytes([kind])), (54, sid)]
        if kind == NAK:
            o.append((56, b"request not valid for this server's lease"))
            yiaddr = "0.0.0.0"
        else:
            o += [(51, times[0]), (58, times[1]), (59, times[2]), (1, mask)]
        pkt = build(2, m["xid"], m["chaddr"], yiaddr=yiaddr, flags=m["flags"], opts=o)
        # From the server's own address, whatever else the device holds, as the server id says.
        s.sendmsg([pkt], [(socket.IPPROTO_IP, IP_PKTINFO, struct.pack("@i4s4s", 0, sid, bytes(4)))],
                   0, ("255.255.255.255" if to_bcast else to, 68))

    while True:
        data, anc, _, src = s.recvmsg(2048, 256)
        dst = None
        for lvl, typ, val in anc:
            if lvl == socket.IPPROTO_IP and typ == IP_PKTINFO and len(val) >= 12:
                dst = socket.inet_ntoa(val[8:12])
        m = parse(data)
        if m is None or m["op"] != 1 or 53 not in m["opts"]:
            continue
        kind, who = m["opts"][53][0], mac(m["chaddr"])
        req, sv = a2s(m["opts"].get(50)), a2s(m["opts"].get(54))
        bcast = dst == "255.255.255.255"
        if kind == DISCOVER:
            addr = leases.get(who) or offers.get(who)
            if addr is None:
                used = set(leases.values()) | set(offers.values())
                free = [a for a in pool if a not in used]
                if not free:
                    log.write("DISCOVER %s answer=none (pool empty)\n" % who)
                    continue
                addr = free[0]
            offers[who] = addr
            reply(OFFER, m, addr, True, None)
            log.write("DISCOVER %s answer=OFFER %s\n" % (who, addr))
            continue
        if kind in (RELEASE, DECLINE):
            leases.pop(who, None)
            offers.pop(who, None)
            log.write("%s %s\n" % (NAMES[kind], who))
            continue
        if kind != REQUEST:
            log.write("%s %s ignored\n" % (NAMES.get(kind, kind), who))
            continue
        ci = m["ciaddr"]
        wrong_net = False
        if sv is not None and ci == "0.0.0.0" and req is not None:
            state = "SELECTING"
            if sv != server:
                offers.pop(who, None)
                answer = "silent"
            elif offers.get(who) == req or leases.get(who) == req:
                answer = "ACK"
            else:
                answer = "NAK"
        elif sv is None and req is not None and ci == "0.0.0.0":
            state = "INIT-REBOOT"
            if ipaddress.ip_address(req) not in net:
                answer, wrong_net = "NAK", True
            elif who not in leases:
                answer = "silent"
            else:
                answer = "ACK" if leases[who] == req else "NAK"
        elif sv is None and req is None and ci != "0.0.0.0":
            state = "REBINDING" if bcast else "RENEWING"
            answer = "ACK" if leases.get(who) == ci else "NAK"
        else:
            state = "none"
            answer = "NAK"
        log.write("REQUEST %s state=%s dst=%s ciaddr=%s requested=%s server-id=%s answer=%s\n" % (
            who, state, "broadcast" if bcast else "unicast", ci, req or "-", sv or "-", answer))
        if answer == "ACK":
            addr = req if req is not None else ci
            leases[who] = addr
            offers.pop(who, None)
            # RFC 2131 4.1: to ciaddr when it is set, else broadcast (the client has no address yet).
            reply(ACK, m, addr, ci == "0.0.0.0", ci)
        elif answer == "NAK":
            # A NAK ends the client's lease here, so a later renewal of it is refused too; a request for
            # another network's address says nothing about the lease held on this one.
            if not wrong_net:
                leases.pop(who, None)
            reply(NAK, m, None, True, None)


def probe(dev, wrong):
    """The server's own controls, from a client of the probe's own."""
    s = sock(dev, 68)
    hw = bytes([0x02, 0x00, 0x5e]) + os.urandom(3)

    def ask(kind, ciaddr="0.0.0.0", opts=(), to="255.255.255.255"):
        xid = os.urandom(4)
        s.sendto(build(1, xid, hw, ciaddr=ciaddr, opts=[(53, bytes([kind]))] + list(opts)), (to, 67))
        end = time.time() + 4
        while time.time() < end:
            r, _, _ = select.select([s], [], [], max(0, end - time.time()))
            if not r:
                break
            data, _, _, _ = s.recvmsg(2048, 256)
            m = parse(data)
            if m and m["op"] == 2 and m["xid"] == xid and 53 in m["opts"]:
                return NAMES.get(m["opts"][53][0], "?"), m
        return "none", None

    def lease():
        ans, m = ask(DISCOVER)
        if ans != "OFFER":
            print("PROBE discover answer=%s" % ans)
            return None, None
        addr, server = m["yiaddr"], a2s(m["opts"].get(54))
        ans, _ = ask(REQUEST, opts=[(50, socket.inet_aton(addr)), (54, socket.inet_aton(server))])
        print("PROBE selecting answer=%s" % ans)
        if ans != "ACK":
            return None, None
        subprocess.run(["ip", "addr", "replace", addr + "/24", "dev", dev], check=False)
        time.sleep(1)
        return addr, server

    addr, server = lease()
    if addr is None:
        return 1
    # Each shape the server must ACK, before and after each it must NAK.
    print("PROBE init-reboot-own-address answer=%s" % ask(REQUEST, opts=[(50, socket.inet_aton(addr))])[0])
    print("PROBE renewing answer=%s" % ask(REQUEST, ciaddr=addr, to=server)[0])
    print("PROBE rebinding answer=%s" % ask(REQUEST, ciaddr=addr)[0])
    print("PROBE init-reboot-wrong-network answer=%s" % ask(REQUEST, opts=[(50, socket.inet_aton(wrong))])[0])
    # The real line's request: no ciaddr, no requested address, no server id, broadcast. It ends the lease,
    # so a renewal of the same address after it is refused too.
    print("PROBE no-ciaddr-no-requested-no-server-id answer=%s" % ask(REQUEST)[0])
    print("PROBE renewing-after-nak answer=%s" % ask(REQUEST, ciaddr=addr, to=server)[0])
    addr, server = lease()
    if addr is None:
        return 1
    print("PROBE renewing-new-lease answer=%s" % ask(REQUEST, ciaddr=addr, to=server)[0])
    ask(RELEASE, ciaddr=addr, opts=[(54, socket.inet_aton(server))], to=server)
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 8 and sys.argv[1] == "serve":
        serve(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5], int(sys.argv[6]), sys.argv[7])
    elif len(sys.argv) == 4 and sys.argv[1] == "probe":
        sys.exit(probe(sys.argv[2], sys.argv[3]))
    else:
        sys.stderr.write(__doc__)
        sys.exit(2)

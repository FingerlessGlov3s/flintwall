#!/usr/bin/env python3
"""pmtu: does a bulk TCP transfer get through a path with a smaller MTU, each way, and what MSS and
path MTU did each end settle on (scaling round 2, part C: a tunnel's or PPP session's WAN).

    pmtu.py serve <port>
        on the server: accept on every address, both families. A client's first line says what to
        do: "PUT <n>" reads n bytes then answers, "GET <n>" sends n bytes. Either way the answer
        line is this end's view: the MSS it sends with (TCP_MAXSEG, the smaller of the client's
        SYN's MSS option and its own path) and the path MTU its socket has cached. Until killed.
    pmtu.py run <dst> <port> <PUT|GET> <bytes> <seconds>
        on the client: one transfer, given <seconds> to finish. One line:
            result=ok|stalled|refused secs= bytes= mss-here= pmtu-here= mss-there= pmtu-there=
        "stalled" is a transfer that didn't finish in time: a black hole, if the path drops what's
        too big and nobody says so.

Nothing here needs more than Python's standard library.
"""
import socket
import sys
import threading
import time

IP_MTU, IPV6_MTU = 14, 24


def view(s):
    mss = s.getsockopt(socket.IPPROTO_TCP, socket.TCP_MAXSEG)
    try:
        if s.family == socket.AF_INET6:
            mtu = s.getsockopt(socket.IPPROTO_IPV6, IPV6_MTU)
        else:
            mtu = s.getsockopt(socket.IPPROTO_IP, IP_MTU)
    except OSError:
        mtu = 0
    return mss, mtu


def handle(c):
    try:
        c.settimeout(120)
        f = c.makefile("rb")
        op, n = f.readline().split()
        n = int(n)
        if op == b"PUT":
            left = n
            while left > 0:
                b = f.read(min(left, 1 << 16))
                if not b:
                    return
                left -= len(b)
        else:
            chunk = b"x" * (1 << 16)
            left = n
            while left > 0:
                c.sendall(chunk[: min(left, len(chunk))])
                left -= min(left, len(chunk))
        mss, mtu = view(c)
        c.sendall(b"\nmss-there=%d pmtu-there=%d\n" % (mss, mtu))
    except (OSError, ValueError):
        pass
    finally:
        c.close()


def serve(port):
    ls = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    ls.bind(("::", port))
    ls.listen(64)
    while True:
        c, _ = ls.accept()
        threading.Thread(target=handle, args=(c,), daemon=True).start()


def run(dst, port, op, n, secs):
    fam = socket.AF_INET6 if ":" in dst else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(secs)
    t0 = time.time()
    try:
        s.connect((dst, port))
    except OSError:
        print("result=refused secs=%.2f" % (time.time() - t0))
        return
    got = 0
    tail = b""
    result = "ok"
    try:
        s.sendall(b"%s %d\n" % (op.encode(), n))
        if op == "PUT":
            chunk = b"x" * (1 << 16)
            left = n
            while left > 0:
                s.sendall(chunk[: min(left, len(chunk))])
                left -= min(left, len(chunk))
            got = n
        while True:
            s.settimeout(max(0.1, secs - (time.time() - t0)))
            b = s.recv(1 << 16)
            if not b:
                break
            if op == "GET":
                got += len(b)
            tail = (tail + b)[-200:]
    except OSError:
        result = "stalled"
    mss, mtu = view(s)
    there = tail.decode(errors="replace").strip().splitlines()[-1] if b"mss-there" in tail else "mss-there=? pmtu-there=?"
    if op == "GET" and got < n:
        result = "stalled"
    print("result=%s secs=%.2f bytes=%d mss-here=%d pmtu-here=%d %s" % (result, time.time() - t0, got, mss, mtu, there))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[:1] == ["serve"]:
        serve(int(a[1]))
    elif a[:1] == ["run"]:
        run(a[1], int(a[2]), a[3], int(a[4]), float(a[5]))
    else:
        sys.exit(__doc__)

#!/usr/bin/env python3
"""occ: real TCP connections opened and closed from one source address, for scaling round 2b's
per-source rate (A-835): what a legitimate busy client does, and a fast open/close flood. Each
connection is a whole one, SYN to FIN both ways, so the router keeps its entry in TIME_WAIT, which
flood.c's reset-closed connections don't.

    occ.py flood <src> <dst> <ports> <rate> <seconds>
        <rate> connections a second, paced, to <dst> on <ports> (comma-separated, in turn)
    occ.py page <src> <dst> <port> <objects> <parallel> [<pages> <every>]
        a page of <objects> fetched one connection each, <parallel> at a time, no keep-alive: each
        connection sends a request and reads the echo before closing; <pages> pages, one every <every>
        seconds (a NAT'd office's users, one after another)
    occ.py burst <src> <dst> <port> <n>
        <n> connections at once

    occ.py probe <src|any> <dst> <port> <seconds> [<ping address>]
        one connection a second to <dst>:<port>, each line "probe ok <ms>" or "probe fail", and a ping
        of <ping address> after each, "ping ok" or "ping fail": is something still reachable

A connect not answered in 1 s is counted refused (the SYN's first retransmission is at 1 s, and a
source refused by the rate gets none). Prints one line per second, "sec=<n> opened=<n> refused=<n>",
and a last line, "opened=<n> refused=<n> peak-per-second=<n> peak-per-100ms=<n> seconds=<s>".
Nothing here needs more than Python's standard library. Run with the client's sysctls for many
connections from one address: net.ipv4.tcp_tw_reuse=1 and ip_local_port_range 1024 65535.
"""
import errno
import selectors
import socket
import sys
import time

TIMEOUT = 1.0


def family(addr):
    return socket.AF_INET6 if ":" in addr else socket.AF_INET


def bind(s, src):
    """Binds to src, which may be one of the many clients behind the client: local there by a local
    route, which IPv6 binds only with IPV6_FREEBIND (78), as hold.c does."""
    if s.family == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, 78, 1)
    else:
        s.setsockopt(socket.IPPROTO_IP, 15, 1)  # IP_FREEBIND
    s.bind((src, 0))


class Run:
    def __init__(self, src, dst):
        self.src, self.dst = src, dst
        self.sel = selectors.DefaultSelector()
        self.pending = {}  # socket -> (deadline, on_done)
        self.opened = self.refused = 0
        self.t0 = time.monotonic()
        self.per_sec = {}
        self.per_100ms = {}
        self.last_print = 0

    def start(self, port, on_done=None, payload=b""):
        s = socket.socket(family(self.dst), socket.SOCK_STREAM)
        s.setblocking(False)
        bind(s, self.src)
        try:
            s.connect((self.dst, port))
        except BlockingIOError:
            pass
        except OSError:
            s.close()
            self.refused += 1
            return
        self.pending[s] = (time.monotonic() + TIMEOUT, on_done, payload, "connect")
        self.sel.register(s, selectors.EVENT_WRITE)

    def _finish(self, s, ok):
        _, on_done, _, _ = self.pending.pop(s)
        try:
            self.sel.unregister(s)
        except (KeyError, ValueError):
            pass
        s.close()
        if ok:
            self.opened += 1
            el = time.monotonic() - self.t0
            self.per_sec[int(el)] = self.per_sec.get(int(el), 0) + 1
            self.per_100ms[int(el * 10)] = self.per_100ms.get(int(el * 10), 0) + 1
        else:
            self.refused += 1
        if on_done:
            on_done(ok)

    def poll(self, wait):
        for key, ev in self.sel.select(timeout=max(0.0, wait)):
            s = key.fileobj
            if s not in self.pending:
                continue
            deadline, on_done, payload, state = self.pending[s]
            if state == "connect":
                err = s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err:
                    self._finish(s, False)
                    continue
                if not payload:
                    self._finish(s, True)
                    continue
                try:
                    s.send(payload)
                except OSError:
                    self._finish(s, False)
                    continue
                self.pending[s] = (deadline + 2, on_done, payload, "read")
                self.sel.modify(s, selectors.EVENT_READ)
            else:
                try:
                    s.recv(65536)
                except OSError:
                    pass
                self._finish(s, True)
        now = time.monotonic()
        for s, (deadline, *_rest) in list(self.pending.items()):
            if now > deadline:
                self._finish(s, False)
        sec = int(now - self.t0)
        if sec > self.last_print:
            for k in range(self.last_print, sec):
                print(f"sec={k} opened={self.per_sec.get(k, 0)}", flush=True)
            self.last_print = sec

    def drain(self):
        while self.pending:
            self.poll(0.05)

    def summary(self):
        print(f"opened={self.opened} refused={self.refused} peak-per-second={max(self.per_sec.values(), default=0)} "
              f"peak-per-100ms={max(self.per_100ms.values(), default=0)} seconds={time.monotonic() - self.t0:.2f}", flush=True)


def flood(src, dst, ports, rate, secs):
    r = Run(src, dst)
    ports = [int(p) for p in ports.split(",")]
    n = 0
    end = r.t0 + secs
    while time.monotonic() < end:
        due = int((time.monotonic() - r.t0) * rate)
        while n < due:
            r.start(ports[n % len(ports)])
            n += 1
        r.poll(0.001)
    r.drain()
    r.summary()


def page(src, dst, port, objects, parallel, pages=1, every=0.0):
    r = Run(src, dst)
    req = b"GET /object HTTP/1.1\r\nHost: lab.example\r\nConnection: close\r\n\r\n"
    left = {"n": 0}

    def one_page():
        state = {"todo": objects, "running": 0}

        def next_one(ok=None):
            if ok is not None:
                state["running"] -= 1
            while state["running"] < parallel and state["todo"] > 0:
                state["todo"] -= 1
                state["running"] += 1
                r.start(port, next_one, req)
        next_one()

    started = 0
    while started < pages or r.pending:
        if started < pages and time.monotonic() >= r.t0 + started * every:
            one_page()
            started += 1
        r.poll(0.002)
    del left
    r.summary()


def burst(src, dst, port, n):
    r = Run(src, dst)
    for _ in range(n):
        r.start(port)
    r.drain()
    r.summary()


def probe(src, dst, port, secs, pingto=None):
    import subprocess
    end = time.monotonic() + secs
    while time.monotonic() < end:
        t0 = time.monotonic()
        x = socket.socket(family(dst), socket.SOCK_STREAM)
        x.settimeout(2)
        try:
            if src != "any":
                bind(x, src)
            x.connect((dst, port))
            print("probe ok %d" % ((time.monotonic() - t0) * 1000), flush=True)
        except OSError:
            print("probe fail", flush=True)
        finally:
            x.close()
        if pingto:
            ok = subprocess.run(["ping", "-c", "1", "-W", "1", pingto], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0
            print("ping %s" % ("ok" if ok else "fail"), flush=True)
        time.sleep(max(0, 1 - (time.monotonic() - t0)))


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "flood":
        flood(a[1], a[2], a[3], float(a[4]), float(a[5]))
    elif a[0] == "page":
        page(a[1], a[2], int(a[3]), int(a[4]), int(a[5]), int(a[6]) if len(a) > 6 else 1, float(a[7]) if len(a) > 7 else 0.0)
    elif a[0] == "probe":
        probe(a[1], a[2], int(a[3]), float(a[4]), a[5] if len(a) > 5 else None)
    elif a[0] == "burst":
        burst(a[1], a[2], int(a[3]), int(a[4]))
    else:
        sys.exit(__doc__)

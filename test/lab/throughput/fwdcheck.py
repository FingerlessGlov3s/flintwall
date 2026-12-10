#!/usr/bin/env python3
"""Port forwards, end to end (scaling round 2): which host and port each forward reaches.

  fwdcheck.py listen <first port> <n>
      on the client: accept TCP on every address, both families, on ports first to first+n-1, and
      answer each connection with the address and port it reached, then close. Until killed.
  fwdcheck.py check <4|6> <router's WAN address> <n> [direct]
      on the server: connect to the router's ports 20000+i for each forward i, and read what answered;
      it must be forward i's own target, 203.0.113.(1+i%250) or 2001:db8:c::(1+i), port 30000+i (as
      scalegen.sh's fwd<N> and pmap<N> write them). With direct, connect to each target itself on
      30000+i instead (pmap<N>'s IPv6 pinholes). Then the deny checks, each of which must get no
      answer: the router's port 20000+n, which nothing forwards, and, unless direct, the first
      forward's target reached directly, not through the forward. The forwards that answered rightly
      are the positive control. One line: ok=, wrong=, none=, and each deny check's result.
"""
import selectors
import socket
import sys
import time


def target(fam, i):
    if fam == 4:
        return f"203.0.113.{1 + i % 250}", 30000 + i
    return f"2001:db8:c::{1 + i:x}", 30000 + i


def listen(first, n):
    sel = selectors.DefaultSelector()
    for p in range(first, first + n):
        s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", p))
        s.listen(4096)
        s.setblocking(False)
        sel.register(s, selectors.EVENT_READ)
    print(f"listening on {first} to {first + n - 1}", flush=True)
    while True:
        for key, _ in sel.select():
            try:
                c, _ = key.fileobj.accept()
            except OSError:
                continue
            addr, port = c.getsockname()[:2]
            if addr.startswith("::ffff:"):
                addr = addr[7:]
            try:
                c.sendall(f"{addr} {port}\n".encode())
            except OSError:
                pass
            c.close()


def ask(fam, host, port, timeout):
    s = socket.socket(socket.AF_INET if fam == 4 else socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        return s.recv(200).decode().strip()
    except OSError as e:
        return None if isinstance(e, (socket.timeout, TimeoutError)) else f"error {e.errno}"
    finally:
        s.close()


def check(fam, router, n, direct):
    ok = wrong = none = 0
    bad = []
    t0 = time.time()
    for i in range(n):
        host, port = target(fam, i)
        got = ask(fam, host if direct else router, port if direct else 20000 + i, 3)
        want = f"{host} {port}"
        if got == want:
            ok += 1
        elif got is None:
            none += 1
            bad.append(f"{i}:none")
        else:
            wrong += 1
            bad.append(f"{i}:{got}")
    took = time.time() - t0
    out = f"IPv{fam} {'pinholes' if direct else 'forwards'} {n}: ok={ok} wrong={wrong} none={none} in {took:.1f} s"
    if bad:
        out += " first-bad=" + ",".join(bad[:5])
    # The deny checks: no answer, or a refusal, is what's wanted; an answer is a hole
    unforwarded = ask(fam, router, 20000 + n, 2)
    out += f"; deny {router} port {20000 + n} (not forwarded): {'ok, no answer' if unforwarded is None or unforwarded.startswith('error') else 'FAILED, answered ' + unforwarded}"
    if not direct:
        host, port = target(fam, 0)
        bypass = ask(fam, host, port, 2)
        out += f"; deny {host} port {port} reached directly: {'ok, no answer' if bypass is None or bypass.startswith('error') else 'FAILED, answered ' + bypass}"
    print(out, flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "listen":
        listen(int(sys.argv[2]), int(sys.argv[3]))
    else:
        check(int(sys.argv[2]), sys.argv[3], int(sys.argv[4]), len(sys.argv) > 5 and sys.argv[5] == "direct")

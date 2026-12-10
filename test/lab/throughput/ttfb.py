#!/usr/bin/env python3
"""Time to first byte of a small reply, through the router: for logsearch.sh.

  ttfb.py serve <port>
      on the server: accept TCP on every address, both families; for each connection read one byte,
      answer 64 bytes, close. Until killed.
  ttfb.py probe <address> <port> <seconds> [every-ms]
      on the client: a new connection every every-ms (10), each timed from the connect's start to the
      reply's first byte, for seconds. Then one line: n=, failed=, p50=, p99=, max= (ms), and the
      count over 10 ms and over 100 ms. A new connection each time, so the router's new-connection
      path (conntrack, the ruleset) is in every sample, as a page load's is.
"""
import socket
import sys
import threading
import time


def serve(port):
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", port))
    s.listen(1024)
    reply = b"x" * 64

    def one(c):
        try:
            c.settimeout(5)
            if c.recv(1):
                c.sendall(reply)
        except OSError:
            pass
        finally:
            c.close()

    while True:
        c, _ = s.accept()
        threading.Thread(target=one, args=(c,), daemon=True).start()


def probe(addr, port, secs, every_ms):
    fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
    took, failed = [], 0
    end = time.monotonic() + secs
    nxt = time.monotonic()
    while time.monotonic() < end:
        t0 = time.monotonic()
        try:
            c = socket.socket(fam, socket.SOCK_STREAM)
            c.settimeout(2)
            c.connect((addr, port))
            c.sendall(b"?")
            if not c.recv(64):
                raise OSError("no reply")
            took.append((time.monotonic() - t0) * 1000)
        except OSError:
            failed += 1
        finally:
            c.close()
        nxt += every_ms / 1000
        time.sleep(max(0, nxt - time.monotonic()))
    took.sort()
    q = lambda f: took[min(len(took) - 1, int(f * len(took)))] if took else -1
    print("n=%d failed=%d p50=%.2f p99=%.2f max=%.2f over10ms=%d over100ms=%d" % (
        len(took), failed, q(0.5), q(0.99), took[-1] if took else -1,
        sum(1 for x in took if x > 10), sum(1 for x in took if x > 100)))


if __name__ == "__main__":
    if sys.argv[1] == "serve":
        serve(int(sys.argv[2]))
    else:
        probe(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]) if len(sys.argv) > 5 else 10)

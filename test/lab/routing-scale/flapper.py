#!/usr/bin/env python3
"""Flaps the feed's default routes on the box's request (feed.sh, TestRoutingScale).

Listens on UDP 7999 on every address. "flap <ms>" withdraws and announces the default route of both
families every <ms> milliseconds, by disabling and enabling BIRD's def4 and def6; "stop" stops and
leaves them announced. Each command is answered "ok" or with what went wrong. The box's test is what
reads the effect, in its own kernel.
"""
import socket
import subprocess
import sys
import threading
import time

CTL = sys.argv[1]
stop = threading.Event()
worker = None


def birdc(cmd):
    subprocess.run(["birdc", "-s", CTL, cmd], check=True, stdout=subprocess.DEVNULL)


def flap(period):
    up = True
    while not stop.is_set():
        verb = "disable" if up else "enable"
        birdc(verb + " def4")
        birdc(verb + " def6")
        up = not up
        stop.wait(period)
    birdc("enable def4")
    birdc("enable def6")


def main():
    global worker
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.bind(("::", 7999))
    while True:
        data, peer = s.recvfrom(256)
        words = data.decode(errors="replace").split()
        try:
            if worker is not None:
                stop.set()
                worker.join()
                worker = None
            if words[:1] == ["flap"]:
                stop.clear()
                worker = threading.Thread(target=flap, args=(int(words[1]) / 1000.0,), daemon=True)
                worker.start()
            elif words[:1] != ["stop"]:
                raise ValueError("unknown command")
            s.sendto(b"ok", peer)
        except Exception as e:  # said back to the box, which fails on it
            s.sendto(("error: %s" % e).encode(), peer)
        print(time.strftime("%H:%M:%S"), peer[0], " ".join(words), flush=True)


main()

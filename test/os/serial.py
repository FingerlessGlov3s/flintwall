#!/usr/bin/env python3
"""Reads a VM's serial console the way an operator would, from QEMU's socket, and keeps a log.

    serial.py <vmid> <logfile> <fifo>

Each line of the log gets a timestamp, so boot phases can be timed from it. Anything written to the
FIFO is sent to the console as keystrokes. It reconnects when the VM restarts. QEMU takes one client
at a time, so stop this before using `qm terminal`.
"""
import os
import re
import select
import socket
import sys
import time

vmid, logpath, fifopath = sys.argv[1:4]
sockpath = f"/var/run/qemu-server/{vmid}.serial0"
ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-B]|\x1b[=>78]|\x0f|\x0e")

if not os.path.exists(fifopath):
    os.mkfifo(fifopath)
fifo = os.open(fifopath, os.O_RDWR | os.O_NONBLOCK)
log = open(logpath, "ab", buffering=0)
# The same lines with their escape codes kept, for a test that reads colour (A-845). The log above
# has them taken out, so its checks read the text.
raw = open(logpath + ".raw", "ab", buffering=0)


def stamp():
    now = time.time()
    return time.strftime("%H:%M:%S", time.localtime(now)).encode() + b".%03d " % ((now % 1) * 1000)


def write_line(line):
    if line.strip():
        raw.write(stamp() + line.replace(b"\r", b"").rstrip() + b"\n")
    line = ANSI.sub(b"", line).replace(b"\r", b"").rstrip()
    if line:
        log.write(stamp() + line + b"\n")


def follow(sock):
    pending = b""
    try:
        while True:
            ready, _, _ = select.select([sock, fifo], [], [], 0.5)
            if fifo in ready:
                sock.sendall(os.read(fifo, 4096))
            if sock in ready:
                data = sock.recv(65536)
                if not data:
                    break
                pending += data
                # Menus redraw with no newline, so a carriage return also ends a line
                parts = re.split(rb"\r\n|\n|\r", pending)
                pending = parts.pop()
                for part in parts:
                    write_line(part)
            elif pending:
                write_line(pending)
                pending = b""
    except OSError:
        pass  # QEMU went away. A socket left from the last run resets rather than closing.
    write_line(pending)


while True:
    sock = socket.socket(socket.AF_UNIX)
    try:
        sock.connect(sockpath)
    except OSError:
        sock.close()
        time.sleep(0.05)
        continue
    log.write(stamp() + b"[serial connected]\n")
    follow(sock)
    log.write(stamp() + b"[serial disconnected]\n")
    sock.close()
    time.sleep(0.05)

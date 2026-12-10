#!/usr/bin/env python3
"""The Proxmox VE API, for the OS tests' pve-api backend (backend.sh). Runs on the runner VM.

    pveapi.py call <METHOD> <path> [key=value ...]     the data, as JSON. A task is waited for
    pveapi.py status <vmid>                            status: running|stopped, as qm prints it
    pveapi.py config <vmid>                            key: value lines, as qm config prints them
    pveapi.py set <vmid> [--key value ...] [--delete k[,k]]   as qm set, waiting for the task
    pveapi.py power <vmid> start|stop|reset|shutdown|resume
    pveapi.py monitor <vmid>                           runs each line of stdin, as qm monitor
    pveapi.py sendkey <vmid> <key>
    pveapi.py upload <storage> <content> <file> [name] replaces <storage>:<content>/<name>
    pveapi.py serial <vmid> <log> <fifo>               serial.py's log, through termproxy
    pveapi.py screendump <vmid> <file.ppm>             the display, through vncproxy

The address and credentials come from the file PVE_API_ENV names, shell style: PVE_HOST, PVE_USER,
PVE_PASSWORD, and PVE_REALM if it isn't pve or pam. PVE_NODE is the node, from the environment or that
file. Nothing here names a host, and nothing prints the password. The ticket is kept beside the file,
readable by its owner alone, and renewed when it's an hour old or refused.

Each failure exits non-zero with the API's own message, as a test reads what it asked for and can't
pass on an error it didn't see.
"""
import http.client
import json
import os
import re
import select
import socket
import ssl
import sys
import time
import urllib.parse

ENV_FILE = os.environ.get("PVE_API_ENV", "")
if not ENV_FILE or not os.path.exists(ENV_FILE):
    sys.exit("pveapi: set PVE_API_ENV to the file with PVE_HOST, PVE_USER and PVE_PASSWORD")
ENV = {}
for raw in open(ENV_FILE):
    raw = raw.strip()
    if "=" in raw and not raw.startswith("#"):
        k, v = raw.split("=", 1)
        ENV[k.strip()] = v.strip().strip("\"'")
HOST = ENV["PVE_HOST"]
NODE = os.environ.get("PVE_NODE") or ENV.get("PVE_NODE") or sys.exit("pveapi: no PVE_NODE")
TICKET_FILE = ENV_FILE + ".ticket"
# The lab's node has its own certificate, as a Proxmox install does: the connection is to the address
# the env file names, on the lab's own network.
CTX = ssl._create_unverified_context()


class APIError(Exception):
    pass


def _conn():
    host, _, port = HOST.partition(":")
    return http.client.HTTPSConnection(host, int(port or 8006), context=CTX, timeout=120)


def _request(method, path, params=None, auth=None, body=None, headers=None):
    h = dict(headers or {})
    if auth:
        h["Cookie"] = "PVEAuthCookie=" + urllib.parse.quote(auth["ticket"], safe="")
        if method != "GET":
            h["CSRFPreventionToken"] = auth["csrf"]
    url = "/api2/json" + path
    if body is None and params:
        enc = urllib.parse.urlencode(params, doseq=True)
        if method in ("GET", "DELETE"):
            url += "?" + enc
        else:
            body = enc.encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
    c = _conn()
    try:
        c.request(method, url, body=body, headers=h)
        r = c.getresponse()
        data = r.read()
    except OSError as e:
        raise APIError("can't reach the API at %s: %s (does the lab's firewall let the runner reach it? with API_TUNNEL=1, is run-all.sh's tunnel up?)" % (HOST, e))
    finally:
        c.close()
    return r.status, r.reason, data


def login():
    for realm in ENV.get("PVE_REALM", "pve pam").split():
        st, _, data = _request(
            "POST", "/access/ticket", {"username": ENV["PVE_USER"] + "@" + realm, "password": ENV["PVE_PASSWORD"]}
        )
        if st == 200:
            d = json.loads(data)["data"]
            auth = {"ticket": d["ticket"], "csrf": d["CSRFPreventionToken"], "at": time.time()}
            fd = os.open(TICKET_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            os.write(fd, json.dumps(auth).encode())
            os.close(fd)
            return auth
    raise APIError("login to the API failed")


def auth():
    try:
        a = json.load(open(TICKET_FILE))
        if time.time() - a["at"] < 3600:
            return a
    except (OSError, ValueError, KeyError):
        pass
    return login()


def api(method, path, params=None, body=None, headers=None):
    a = auth()
    st, reason, data = _request(method, path, params, a, body, headers)
    if st == 401:
        st, reason, data = _request(method, path, params, login(), body, headers)
    if st != 200:
        msg = reason
        try:
            j = json.loads(data)
            msg = (j.get("message") or reason).strip()
            if j.get("errors"):
                msg += " " + json.dumps(j["errors"])
        except ValueError:
            pass
        raise APIError("%s %s: %d %s" % (method, path, st, msg))
    return json.loads(data).get("data") if data else None


def wait_task(upid, timeout=900):
    """Waits for a task, and fails with its own last lines if it didn't end OK."""
    path = "/nodes/%s/tasks/%s" % (NODE, urllib.parse.quote(upid, safe=""))
    end = time.time() + timeout
    while time.time() < end:
        st = api("GET", path + "/status")
        if st.get("status") == "stopped":
            if st.get("exitstatus") != "OK":
                log = api("GET", path + "/log", {"limit": 20}) or []
                raise APIError("task %s: %s: %s" % (st.get("type"), st.get("exitstatus"), " | ".join(l.get("t", "") for l in log)))
            return
        time.sleep(0.3)
    raise APIError("task %s still running after %d s" % (upid, timeout))


def call(method, path, params=None, wait=True):
    out = api(method, path, params)
    if wait and isinstance(out, str) and out.startswith("UPID:"):
        wait_task(out)
    return out


def vm(vmid, rest=""):
    return "/nodes/%s/qemu/%s%s" % (NODE, vmid, rest)


def cmd_config(vmid):
    cfg = call("GET", vm(vmid, "/config"))
    for k in sorted(cfg):
        if k == "digest":
            continue
        v = cfg[k]
        if k in ("description", "sshkeys"):
            v = urllib.parse.unquote(str(v)).replace("\n", " ")
        print("%s: %s" % (k, v))


def cmd_set(vmid, args):
    params, deletes = {}, []
    i = 0
    while i < len(args):
        a = args[i]
        if not a.startswith("--") or i + 1 >= len(args):
            raise APIError("set: expected --key value, got %r" % a)
        key, val = a[2:], args[i + 1]
        if key == "delete":
            deletes += [d for d in val.split(",") if d]
        else:
            params[key] = val
        i += 2
    if deletes:
        params["delete"] = ",".join(deletes)
    if not params:
        return
    call("POST", vm(vmid, "/config"), params)
    # A running VM keeps what it can't hotplug as pending, which qm set would say. So does this.
    pend = [p for p in (call("GET", vm(vmid, "/pending")) or []) if "pending" in p or p.get("delete")]
    touched = set(params) | set(deletes)
    left = [p["key"] for p in pend if p["key"] in touched]
    if left:
        print("pveapi: pending until the VM restarts: %s" % ",".join(left), file=sys.stderr)


def cmd_power(vmid, action):
    if action == "stop":
        # qm stop: off now, whatever the guest is doing
        call("POST", vm(vmid, "/status/stop"), {"timeout": 30})
    elif action == "shutdown":
        call("POST", vm(vmid, "/status/shutdown"), {"timeout": 60, "forceStop": 1})
    else:
        call("POST", vm(vmid, "/status/" + action), {})


def cmd_monitor(vmid):
    for line in sys.stdin:
        line = line.strip()
        if line:
            out = call("POST", vm(vmid, "/monitor"), {"command": line})
            sys.stdout.write((out or "").replace("\r\n", "\n"))
            if out and not out.endswith("\n"):
                sys.stdout.write("\n")


def cmd_upload(storage, content, path, name=None):
    name = name or os.path.basename(path)
    volid = "%s:%s/%s" % (storage, content, name)
    have = call("GET", "/nodes/%s/storage/%s/content" % (NODE, storage), {"content": content}) or []
    if any(v.get("volid") == volid for v in have):
        call("DELETE", "/nodes/%s/storage/%s/content/%s" % (NODE, storage, urllib.parse.quote(volid, safe="")))
    boundary = "----flintwall%d" % int(time.time() * 1000)
    head = (
        '--{b}\r\nContent-Disposition: form-data; name="content"\r\n\r\n{c}\r\n'
        '--{b}\r\nContent-Disposition: form-data; name="filename"; filename="{n}"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
    ).format(b=boundary, c=content, n=name).encode()
    tail = ("\r\n--%s--\r\n" % boundary).encode()
    size = os.path.getsize(path)
    a = auth()
    c = _conn()
    c.putrequest("POST", "/api2/json/nodes/%s/storage/%s/upload" % (NODE, storage))
    c.putheader("Cookie", "PVEAuthCookie=" + urllib.parse.quote(a["ticket"], safe=""))
    c.putheader("CSRFPreventionToken", a["csrf"])
    c.putheader("Content-Type", "multipart/form-data; boundary=" + boundary)
    c.putheader("Content-Length", str(len(head) + size + len(tail)))
    c.endheaders()
    c.send(head)
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            c.send(chunk)
    c.send(tail)
    r = c.getresponse()
    data = r.read()
    if r.status != 200:
        raise APIError("upload %s: %d %s %s" % (volid, r.status, r.reason, data[:300]))
    upid = json.loads(data).get("data")
    if isinstance(upid, str) and upid.startswith("UPID:"):
        wait_task(upid)
    have = call("GET", "/nodes/%s/storage/%s/content" % (NODE, storage), {"content": content}) or []
    got = [v for v in have if v.get("volid") == volid]
    if not got or int(got[0].get("size", -1)) != size:
        raise APIError("upload %s: the storage has %s, not %d bytes" % (volid, got and got[0].get("size"), size))
    print(volid)


ANSI = re.compile(rb"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[()][0-9A-B]|\x1b[=>78]|\x0f|\x0e")


def cmd_serial(vmid, logpath, fifopath):
    """serial.py's job, through the API: the VM's serial0 by termproxy, which runs qm terminal on the
    node, over its websocket. The same log lines, and keystrokes from the same FIFO. QEMU takes one
    client at a time, and so does this. It reconnects when the VM is started again."""
    import websocket  # py3-websocket-client, from setup-runner.sh

    if not os.path.exists(fifopath):
        os.mkfifo(fifopath)
    fifo = os.open(fifopath, os.O_RDWR | os.O_NONBLOCK)
    log = open(logpath, "ab", buffering=0)
    # The same lines with their escape codes kept, for a test that reads colour (A-845). The log
    # above has them taken out, so its checks read the text.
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

    def connect():
        tp = api("POST", vm(vmid, "/termproxy"), {"serial": "serial0"})
        a = auth()
        url = "wss://%s/api2/json/nodes/%s/qemu/%s/vncwebsocket?port=%s&vncticket=%s" % (
            HOST if ":" in HOST else HOST + ":8006",
            NODE,
            vmid,
            tp["port"],
            urllib.parse.quote(tp["ticket"], safe=""),
        )
        ws = websocket.create_connection(
            url,
            sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
            header=["Cookie: PVEAuthCookie=" + urllib.parse.quote(a["ticket"], safe="")],
            subprotocols=["binary"],
            timeout=10,
        )
        ws.send(tp["user"] + ":" + tp["ticket"] + "\n")
        first = ws.recv()
        if isinstance(first, str):
            first = first.encode()
        if not first.startswith(b"OK"):
            ws.close()
            raise APIError("termproxy refused the ticket: %r" % first[:60])
        ws.send("1:200:50:")
        return ws, first[2:]

    def qemu_pid():
        # The VM's QEMU process, started or frozen, or None. termproxy on a stopped VM answers anyway,
        # with qm terminal's "not running", and keeps the socket open, as it does when QEMU goes. So a
        # session is the one QEMU process's: a stop and a start in between is a new one.
        try:
            st = api("GET", vm(vmid, "/status/current"))
            return st.get("pid") if st.get("status") == "running" else None
        except Exception:
            return None

    def follow(ws, pending, pid):
        last_ping = last_check = time.time()
        sock = ws.sock
        try:
            while True:
                ready, _, _ = select.select([sock, fifo], [], [], 0.5)
                if fifo in ready:
                    data = os.read(fifo, 4096)
                    if data:
                        ws.send(b"0:%d:" % len(data) + data, opcode=websocket.ABNF.OPCODE_BINARY)
                # TLS can hold a whole frame that select doesn't see
                if sock in ready or (hasattr(sock, "pending") and sock.pending() > 0):
                    op, data = ws.recv_data()
                    if op == websocket.ABNF.OPCODE_CLOSE:
                        break
                    pending += data
                    parts = re.split(rb"\r\n|\n|\r", pending)
                    pending = parts.pop()
                    for part in parts:
                        write_line(part)
                else:
                    if pending:
                        write_line(pending)
                        pending = b""
                    # QEMU gone, and termproxy hasn't said so: the session is over.
                    if time.time() - last_check > 1:
                        last_check = time.time()
                        if qemu_pid() != pid:
                            break
                if time.time() - last_ping > 20:
                    ws.send("2")
                    last_ping = time.time()
        except (OSError, websocket.WebSocketException):
            pass
        write_line(pending)

    while True:
        pid = qemu_pid()
        if not pid:
            time.sleep(0.2)
            continue
        try:
            ws, rest = connect()
        except Exception:  # the VM isn't running, or the node is busy: try again, as serial.py does
            time.sleep(0.3)
            continue
        log.write(stamp() + b"[serial connected]\n")
        follow(ws, rest, pid)
        log.write(stamp() + b"[serial disconnected]\n")
        try:
            ws.close()
        except Exception:
            pass
        time.sleep(0.05)


def _des_key(password):
    # VNC's authentication takes the password's first 8 bytes with each byte's bits reversed.
    key = (password.encode() + b"\0" * 8)[:8]
    return bytes(int("{:08b}".format(b)[::-1], 2) for b in key)


def cmd_screendump(vmid, out):
    """QEMU's screen, as a PPM, through vncproxy and its websocket: the API gives qm monitor's
    screendump to root alone. RFB 3.8 with VNC authentication by the proxy's ticket, one full update
    in raw 32-bit pixels."""
    import struct

    import websocket
    from Crypto.Cipher import DES  # py3-pycryptodome, from setup-runner.sh

    vp = api("POST", vm(vmid, "/vncproxy"), {"websocket": 1})
    a = auth()
    url = "wss://%s/api2/json/nodes/%s/qemu/%s/vncwebsocket?port=%s&vncticket=%s" % (
        HOST if ":" in HOST else HOST + ":8006",
        NODE,
        vmid,
        vp["port"],
        urllib.parse.quote(vp["ticket"], safe=""),
    )
    ws = websocket.create_connection(
        url,
        sslopt={"cert_reqs": ssl.CERT_NONE, "check_hostname": False},
        header=["Cookie: PVEAuthCookie=" + urllib.parse.quote(a["ticket"], safe="")],
        subprotocols=["binary"],
        timeout=20,
    )
    buf = bytearray()

    def take(n):
        while len(buf) < n:
            d = ws.recv()
            buf.extend(d.encode() if isinstance(d, str) else d)
        out_ = bytes(buf[:n])
        del buf[:n]
        return out_

    def send(b):
        ws.send(b, opcode=websocket.ABNF.OPCODE_BINARY)

    if not take(12).startswith(b"RFB "):
        raise APIError("screendump: not an RFB server")
    send(b"RFB 003.008\n")
    types = take(take(1)[0])
    if 2 not in types:
        raise APIError("screendump: no VNC authentication offered: %r" % types)
    send(b"\x02")
    send(DES.new(_des_key(vp["ticket"]), DES.MODE_ECB).encrypt(take(16)))
    if struct.unpack(">I", take(4))[0] != 0:
        raise APIError("screendump: VNC authentication refused")
    send(b"\x01")  # shared
    w, h = struct.unpack(">HH", take(4))
    take(16)
    take(struct.unpack(">I", take(4))[0])
    # 32 bits, little-endian, true colour, red at 16, green at 8, blue at 0
    send(b"\x00\x00\x00\x00" + struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0))
    send(struct.pack(">BxHi", 2, 1, 0))  # raw only
    send(struct.pack(">BBHHHH", 3, 0, 0, 0, w, h))
    img = bytearray(w * h * 3)
    covered = 0
    while covered < w * h:
        mtype = take(1)[0]
        if mtype != 0:
            raise APIError("screendump: unexpected message %d" % mtype)
        take(1)
        for _ in range(struct.unpack(">H", take(2))[0]):
            x, y, rw, rh, enc = struct.unpack(">HHHHi", take(12))
            if enc != 0:
                raise APIError("screendump: encoding %d, not raw" % enc)
            px = take(rw * rh * 4)
            for row in range(rh):
                for col in range(rw):
                    i = (row * rw + col) * 4
                    j = ((y + row) * w + x + col) * 3
                    img[j : j + 3] = bytes((px[i + 2], px[i + 1], px[i]))
            covered += rw * rh
    ws.close()
    with open(out, "wb") as f:
        f.write(b"P6\n%d %d\n255\n" % (w, h))
        f.write(img)


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    op, args = argv[1], argv[2:]
    try:
        if op == "call":
            params = dict(a.split("=", 1) for a in args[2:])
            out = call(args[0].upper(), args[1], params or None)
            print(json.dumps(out))
        elif op == "status":
            print("status: %s" % call("GET", vm(args[0], "/status/current"))["status"])
        elif op == "config":
            cmd_config(args[0])
        elif op == "set":
            cmd_set(args[0], args[1:])
        elif op == "power":
            cmd_power(args[0], args[1])
        elif op == "monitor":
            cmd_monitor(args[0])
        elif op == "sendkey":
            call("PUT", vm(args[0], "/sendkey"), {"key": args[1]})
        elif op == "upload":
            cmd_upload(*args)
        elif op == "serial":
            cmd_serial(*args)
        elif op == "screendump":
            cmd_screendump(*args)
        else:
            sys.exit("pveapi: unknown operation %s" % op)
    except APIError as e:
        sys.exit("pveapi: %s" % e)


if __name__ == "__main__":
    main(sys.argv)

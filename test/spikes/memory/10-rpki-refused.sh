#!/bin/sh
# Does BIRD read a socket that its RPKI rx hook has closed (A-3580, fix-socket-rx-closed-use-after-free.patch)?
# One BIRD under valgrind, with two RPKI protocols asking for RTR version 1 at least (one over IPv4, one over
# IPv6) of a cache that speaks version 0 only and answers every query with an Error Report (unsupported
# version, its own 0). Each session ends in the rx hook closing its own socket. Before the patch valgrind
# reports an invalid read in sockets_fire() after sk_read(); after it, none.
#
#   sh 10-rpki-refused.sh <path to bird> [seconds, default 20]
#
# Prints the number of queries the cache refused on each family (the positive control that the path ran),
# valgrind's error count, and the invalid reads in sockets_fire with their first frames. Runs in two
# namespaces; nothing goes to the kernel's tables. Needs valgrind and python3.
set -u
BIRD=$1; SECS=${2:-20}
BIRDC=$(dirname "$BIRD")/birdc
[ -x "$BIRDC" ] || BIRDC=/usr/sbin/birdc
D=$(mktemp -d)
crashes() { dmesg | grep -cE 'bird\[[0-9]+\]: segfault|traps: bird\['; }
before=$(crashes)
B="ip netns exec fwr-b"
C="ip netns exec fwr-c"

cleanup() {
	for ns in fwr-b fwr-c; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
	[ "${KEEP_LOG:-}" = 1 ] || rm -rf "$D"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

ip netns add fwr-b; ip netns add fwr-c
ip -n fwr-b link set lo up; ip -n fwr-c link set lo up
ip -n fwr-b link add eth0 type veth peer name eth0 netns fwr-c
ip -n fwr-b addr add 198.51.100.1/24 dev eth0
ip -n fwr-b addr add 2001:db8:f002::1/64 dev eth0 nodad
ip -n fwr-c addr add 198.51.100.2/24 dev eth0
ip -n fwr-c addr add 2001:db8:f002::2/64 dev eth0 nodad
ip -n fwr-b link set eth0 up; ip -n fwr-c link set eth0 up

# The cache: every PDU it is sent is answered with an Error Report, version 0, code 4 (unsupported version).
cat >"$D/cache.py" <<'EOF'
import socket, struct, sys, threading
counts = {"4": 0, "6": 0}
lock = threading.Lock()
def serve(c, fam):
    try:
        while True:
            h = b""
            while len(h) < 8:
                d = c.recv(8 - len(h))
                if not d:
                    return
                h += d
            n = struct.unpack("!I", h[4:8])[0]
            left = max(0, n - 8)
            while left:
                d = c.recv(left)
                if not d:
                    return
                left -= len(d)
            with lock:
                counts[fam] += 1
            c.sendall(struct.pack("!BBHI", 0, 10, 4, 16) + struct.pack("!II", 0, 0))
    except OSError:
        pass
    finally:
        c.close()
def listen(fam, addr):
    s = socket.socket(socket.AF_INET if fam == "4" else socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 3323)); s.listen(64)
    while True:
        c, _ = s.accept()
        threading.Thread(target=serve, args=(c, fam), daemon=True).start()
for fam, addr in (("4", "198.51.100.2"), ("6", "2001:db8:f002::2")):
    threading.Thread(target=listen, args=(fam, addr), daemon=True).start()
for line in sys.stdin:
    with lock:
        print("refused ipv4 %d ipv6 %d" % (counts["4"], counts["6"]), flush=True)
EOF
mkfifo "$D/ask"
$C python3 -I "$D/cache.py" <"$D/ask" >"$D/cache.out" 2>&1 &
exec 3>"$D/ask"
sleep 1

cat >"$D/bird.conf" <<'EOF'
router id 192.0.2.1;
log stderr all;
roa4 table r4;
roa6 table r6;
protocol rpki rpki4 { roa4 { table r4; }; remote 198.51.100.2 port 3323; min version 1; retry keep 1; }
protocol rpki rpki6 { roa6 { table r6; }; remote 2001:db8:f002::2 port 3323; min version 1; retry keep 1; }
EOF
$B valgrind --error-limit=no --num-callers=12 --log-file="$D/vg.log" "$BIRD" -f -c "$D/bird.conf" -s "$D/bird.ctl" >"$D/bird.out" 2>&1 &
sleep "$SECS"
$B "$BIRDC" -s "$D/bird.ctl" show protocols 2>&1 | grep -E '^rpki' || echo "birdc: no answer"
$B "$BIRDC" -s "$D/bird.ctl" down >/dev/null 2>&1
i=0; while $B pidof valgrind.bin memcheck-amd64-linux bird >/dev/null 2>&1 && [ "$i" -lt 60 ]; do sleep 1; i=$((i + 1)); done
echo >&3
sleep 1
tail -1 "$D/cache.out"
grep -E 'ERROR SUMMARY' "$D/vg.log"
# valgrind prints an error's stack once per context; the summary counts every occurrence.
echo "invalid reads reported: $(grep -c 'Invalid read' "$D/vg.log"), of them at sockets_fire: $(grep -A1 'Invalid read' "$D/vg.log" | grep -c 'sockets_fire')"
grep -m1 -A7 'Invalid read' "$D/vg.log"
echo "kernel log crashes during the run: $(($(crashes) - before))"

# Helpers the update-flow OS tests (19 and 40 to 47) share: the box driven through the core as root's CLI, the
# state read from /system/update, the releases from the updates stage. Sourced after lib.sh and
# trial-lib.sh, on the machine that runs the tests.
#
# A test that uses it starts from a fresh install of $FROM (as test 19 does), has $GOOD built from the
# same commit, and the releases in $REL (run-all.sh's updates stage: lab.pub, flintwall-$GOOD-x86_64.fwi
# and, since the mirror test, index/ with the index signed by the lab key).

FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
BOX6=${BOX6:-2001:db8:90::11}
# The runner's own addresses on the box's network, where a source or a backup server is served from.
HOST4=${HOST4:-10.90.0.1}
HOST6=${HOST6:-2001:db8:90::1}
REL=$WORK/releases
STAGE=/var/lib/flintwall/staging
FILE=flintwall-$GOOD-x86_64.fwi
A=zroot/ROOT/fw-$FROM
B=zroot/ROOT/fw-$GOOD

fwu() { box "/usr/sbin/fw-update $*"; }
# cli runs a line as root's CLI, with its exit status last.
cli() { box "flint $* 2>&1; echo rc=\$?"; }
# session runs lines on stdin as one CLI session, so a commit follows its set.
session() { box 'flint 2>&1; echo rc=$?'; }
status() { box 'flint status /system/update 2>&1'; }
state() { status | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
# status6 reads the same through the first user's CLI over IPv6.
status6() { ADMIN_ADDR=$BOX6 admin '/system/update status' 2>&1; }
# alarms are the health object's, which lists each one raised.
alarms() { box 'flint get /system/health 2>&1'; }
history() { box 'flint /system/update/history print 2>&1'; }
put() { box "cat >$STAGE/$1" <"$REL/$1"; }
# The versions only: the listing also names zroot/ROOT itself.
bes() { box 'zfs list -H -o name -t filesystem -r zroot/ROOT | grep "^zroot/ROOT/" | sort'; }
datasets() { box 'zfs list -H -o name -t all | sort'; }
bootnext() { box efibootmgr | sed -n 's/^BootNext: //p'; }
trial_entry() { box efibootmgr | sed -n 's/^Boot\([0-9A-F]\{4\}\)\*\{0,1\} Flintwall trial.*/\1/p'; }

wait_state() { # <state prefix> <seconds>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		case $(state) in "$1"*) return 0 ;; esac
		sleep 2
	done
	return 1
}

# wait_up waits for the box after something that reboots or resets it, then for the boot to settle.
wait_up() { # <seconds>
	wait_ssh "${1:-400}" || return 1
	wait_settled 120
}

# fresh_install installs $FROM from the image prepare fetched, with an IPv6 management address, and
# trusts the lab's key for the index and the files, as test 19 does.
fresh_install() {
	[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM: run prepare with VERSION=$FROM"; return 1; }
	[ -s "$REL/lab.pub" ] && [ -s "$REL/$FILE" ] || { fail "no $REL/lab.pub and $FILE: run the updates stage"; return 1; }
	note "a fresh install of $FROM, with an IPv6 management address"
	# Tests 13 and 16 take the runner's IPv6 address off the bridge at their end: put it back, or every IPv6 read says "Network unreachable".
	ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	PASS_HASH=$(test_password_hash)
	export PASS_HASH
	install_and_boot "mgmt-ipv6=$BOX6/64" "$@" || return 1
	check "on $FROM, installed from its image" "$A" "$(root_now)"
	box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
}

# settings <line>...: the lines, then a commit, as one session.
settings() {
	{
		for _l in "$@"; do printf '%s\n' "$_l"; done
		printf '/commit message="update test"\n'
	} | session
}

# serve_dir <dir> <port> <family>: an HTTP server on the runner for a directory, on one family alone
# (4 or 6), logging each request line. Prints the pid. Stopped by stop_serving with that pid.
serve_dir() {
	_bind=0.0.0.0
	[ "$3" = 6 ] && _bind='::'
	_log=$WORK/serve-$2.log
	: >"$_log"
	python3 -u - "$1" "$2" "$_bind" >"$_log" 2>&1 <<'PY' &
import http.server, os, re, socket, sys
d, port, bind = sys.argv[1], int(sys.argv[2]), sys.argv[3]
class H(http.server.BaseHTTPRequestHandler):
    # Files of one directory, with the Range header honoured (206), which a resumed download needs.
    def log_message(self, fmt, *a): pass
    def do_GET(self):
        name = os.path.basename(self.path.split('?')[0])
        path = os.path.join(d, name)
        if not os.path.isfile(path):
            self.send_response(404); self.end_headers(); print(self.client_address[0], 'GET', name, 404, flush=True); return
        size = os.path.getsize(path)
        start, code = 0, 200
        m = re.match(r'bytes=(\d+)-', self.headers.get('Range', ''))
        if m and int(m.group(1)) < size:
            start, code = int(m.group(1)), 206
        self.send_response(code)
        self.send_header('Content-Length', str(size - start))
        self.send_header('Accept-Ranges', 'bytes')
        if code == 206:
            self.send_header('Content-Range', 'bytes %d-%d/%d' % (start, size - 1, size))
        self.end_headers()
        print(self.client_address[0], 'GET', name, code, 'range-from=%d' % start, flush=True)
        try:
            with open(path, 'rb') as f:
                f.seek(start)
                while True:
                    b = f.read(65536)
                    if not b: break
                    self.wfile.write(b)
        except (BrokenPipeError, ConnectionResetError):
            pass
class S(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6 if ':' in bind else socket.AF_INET
    def server_bind(self):
        if self.address_family == socket.AF_INET6:
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        super().server_bind()
S((bind, port), H).serve_forever()
PY
	echo $!
}
stop_serving() { # <pid recorded by serve_dir>
	[ -n "$1" ] && ps -o args= -p "$1" 2>/dev/null | grep -q 'python3' && kill "$1" 2>/dev/null
	return 0
}

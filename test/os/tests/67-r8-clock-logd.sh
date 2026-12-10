#!/bin/sh
# The two image checks the clock and logging fixes left owed (R8-CLOCK-1, R8-LOGGING-1), on the
# real core, the real logd and the real boot, over IPv4 and IPv6 where an address is involved.
#
# Part 1, logd's worker under Landlock (A-4160), on a booted image:
#   - the kernel's list of security modules has landlock, the worker runs, said nothing of not holding
#     itself to its files, and has not restarted;
#   - /etc/resolv.conf is a link into /run whose target is written after logd starts: a collector given by
#     NAME (the box's own resolver answers it from /ip/dns/static) gets its lines, over IPv4 and over IPv6
#     (the runner captures them); control: the same collector by address, and a marker the capture must see;
#   - the zone: a change of time-zone-name makes the worker's next timestamps carry the new offset (the
#     worker reads the zone file through its rules); control: before the change the offset is Z or +00:00;
#   - after all of it the worker has not restarted.
#
# Part 2, the clock flow (A-4080): files made old on purpose in logd's log directory
# (rotated files of a disk action, retention 7d) (the DHCP forensic files and the connection log and audit segments are not made here, see the results), the clock set two
# years on, then a restart of the core, then a reboot of the box. The files are kept and the alarm is
# there. Control, first: with the clock right, the same kind of file past its retention goes (so the
# keeping is the guard's and not the files being too young), and a restart of the core without a step
# holds nothing. After the clock is put right (and, for the reboot, a time source given) the hold ends and
# the files go.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
need_checks 40

BOX6=${BOX6:-2001:db8:90::11}
HOST6=${HOST6:-2001:db8:90::1}
FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
REL=${REL:-$WORK/releases}
FILE=${FILE:-flintwall-$GOOD-x86_64.fwi}
A=zroot/ROOT/fw-$FROM
ip -6 addr replace "$HOST6/64" dev vmbr90 nodad
fresh_install || results
wait_settled
fl() { box "flint $* 2>&1"; }
# cs <message> <line>...: the lines and a commit as one session; if the commit asks for acknowledgements, once more with them
cs() {
	_msg=$1
	shift
	_try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\"" '/confirm' | session)
	_ack=$(echo "$_try" | sed -n 's/.*\/commit acknowledge=\([A-Za-z0-9,-]*\).*/\1/p' | head -1)
	if [ -n "$_ack" ]; then _try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\" acknowledge=$_ack" '/confirm' | session); fi
	echo "$_try"
}
core_up() { _n=0; until fl get /system/health | grep -q '"id"' || [ $_n -ge 60 ]; do sleep 2; _n=$((_n + 1)); done; }
logd_pids() { box "ps -o pid,ppid,args | grep '[f]lintwall-logd'"; }
restarts() { fl status /system/logging/settings | sed -n 's/^ *"worker-restarts": *\([0-9]*\).*/\1/p' | head -1; }
# capture <family> <marker> <seconds>: the runner's capture of UDP syslog to its own address, which holds the marker or not
capture() { # <family 4|6> <marker> <tries> <what to do on the box>: the command is repeated every 5 s until the marker is seen, a name being tried again after its failures
	_fam=$1 _mark=$2 _tries=$3
	shift 3
	_f=/tmp/r8cap.$$
	if [ "$_fam" = 6 ]; then _flt='ip6 and udp port 514'; else _flt='ip and udp port 514'; fi
	timeout $((_tries * 6 + 20)) tcpdump -i vmbr90 -n -A -l "$_flt" >$_f 2>/dev/null &
	_tp=$!
	sleep 2
	_n=0
	while [ $_n -lt "$_tries" ]; do
		box "$*" >/dev/null 2>&1
		sleep 5
		grep -q "$_mark" $_f 2>/dev/null && break
		_n=$((_n + 1))
	done
	kill $_tp 2>/dev/null
	wait $_tp 2>/dev/null
	cat $_f
	rm -f $_f
}

note "part 1: logd's worker under Landlock on the booted image"
check_has "the kernel's security modules include landlock" "landlock" "$(box 'cat /sys/kernel/security/lsm')"
LOGD=$(box 'ps -eo pid,args' | awk '$2 == "/usr/sbin/flintwall-logd" { print $1 }' | head -n 1)
WORKER=$(box 'ps -eo pid,ppid,args' | awk -v p="$LOGD" '$2 == p && /-worker/ { print $1 }' | head -n 1)
echo "    logd $LOGD, worker $WORKER"
check "logd is running with a worker under it" "yes" "$([ -n "$WORKER" ] && echo yes || echo no)"
check "the worker has not restarted since the boot" "0" "$(restarts)"
check_hasnt "logd's log says nothing of the worker not holding itself to its files" "could not hold itself" "$(box 'cat /var/log/flintwall-logd.log; dmesg')"
L_START=$(box "stat -c %Y /proc/$LOGD")
R_TIME=$(box 'stat -c %Y /run/resolv.conf')
echo "    logd started at $L_START, /run/resolv.conf last written at $R_TIME"
check "/run/resolv.conf was written after logd started (the case the rules must cover)" "yes" "$([ "$R_TIME" -ge "$L_START" ] && echo yes || echo no)"
check "/etc/resolv.conf is the link into /run" "/run/resolv.conf" "$(box 'readlink /etc/resolv.conf')"

note "a collector given by name, answered by a resolver on the runner, after the link's target is written again (a new file)"
cat >/tmp/r8dns.py <<'PY'
import socket, struct, select, sys
names = {b'collector4.lab': ('A', '10.90.0.1'), b'collector6.lab': ('AAAA', '2001:db8:90::1')}
def answer(q):
    i = 12; labels = []
    while q[i]:
        n = q[i]; labels.append(q[i+1:i+1+n]); i += 1 + n
    name = b'.'.join(labels).lower(); qt = struct.unpack('>H', q[i+1:i+3])[0]
    end = i + 5; rr = b''; an = 0; rc = 0
    if name in names:
        t, a = names[name]
        if t == 'A' and qt == 1:
            rr = b'\xc0\x0c' + struct.pack('>HHIH', 1, 1, 60, 4) + socket.inet_pton(socket.AF_INET, a); an = 1
        if t == 'AAAA' and qt == 28:
            rr = b'\xc0\x0c' + struct.pack('>HHIH', 28, 1, 60, 16) + socket.inet_pton(socket.AF_INET6, a); an = 1
    else:
        rc = 3
    return q[:2] + bytes([0x81, 0x80 | rc]) + q[4:6] + struct.pack('>HHH', an, 0, 0) + q[12:end] + rr
socks = []
for fam, addr in ((socket.AF_INET, '10.90.0.1'), (socket.AF_INET6, '2001:db8:90::1')):
    s = socket.socket(fam, socket.SOCK_DGRAM); s.bind((addr, 53)); socks.append(s)
while True:
    r, _, _ = select.select(socks, [], [])
    for s in r:
        d, a = s.recvfrom(512)
        try: s.sendto(answer(d), a)
        except Exception as e: print(e, file=sys.stderr)
PY
python3 /tmp/r8dns.py >/tmp/r8dns.log 2>&1 &
DNS_PID=$!
trap 'kill $DNS_PID 2>/dev/null' EXIT
out=$(cs "collectors" \
	'/system/logging/action add name=by4 target=remote remote=collector4.lab remote-protocol=udp remote-log-format=rfc3164' \
	'/system/logging/action add name=by6 target=remote remote=collector6.lab remote-protocol=udp' \
	'/system/logging/rule add topics=system action=by4' \
	'/system/logging/rule add topics=system action=by6')
echo "$out" | tail -n 3 | cut -c1-200
check_has "the by-name collectors are committed (the UDP warning acknowledged)" "rc=0" "$out"
M0="R8NONAME-$$"
cap=$(capture 4 "$M0" 3 "logger -p daemon.notice -t r8logd $M0")
check_hasnt "control: while the box's resolver is the install's (nothing answers), no line reaches the runner" "$M0" "$cap"
box 'printf "nameserver 10.90.0.1\nnameserver 2001:db8:90::1\n" >/run/resolv.conf.new && mv /run/resolv.conf.new /run/resolv.conf'
M4="R8NAME4-$$"
cap=$(capture 4 "$M4" 14 "logger -p daemon.notice -t r8logd $M4")
check_has "IPv4: a line to the collector given by name arrives" "$M4" "$cap"
M6="R8NAME6-$$"
cap=$(capture 6 "$M6" 14 "logger -p daemon.notice -t r8logd $M6")
check_has "IPv6: a line to the collector given by name arrives" "$M6" "$cap"
check "and the worker has not restarted" "0" "$(restarts)"

note "the zone: BSD time is the box's own zone, read by the worker through its rules"
M=R8ZONE0-$$
cap=$(capture 4 "$M" 14 "logger -p daemon.notice -t r8logd $M")
echo "$cap" | grep -a "$M" | head -n 1 | cut -c1-200 | sed 's/^/    before: /'
_utc=$(date -u +%b)
check_has "control: before the change the stamp is the box's UTC time" "$(date -u +'%b %e %H:' | sed 's/  / /')" "$(echo "$cap" | grep -a "$M" | sed 's/  / /')"
out=$(cs "zone" '/system/clock set time-zone-name=Asia/Tokyo')
check_has "the zone is committed" "rc=0" "$out"
# the worker looks at the zone file once a minute (the zone it read stays until then)
z=0
while [ $z -lt 8 ]; do
	M=R8ZONE1-$$-$z
	cap=$(capture 4 "$M" 14 "logger -p daemon.notice -t r8logd $M")
	want=$(date -u -d "@$(($(date -u +%s) + 9 * 3600))" +'%b %e %H:' | sed 's/  / /')
	echo "$cap" | grep -a "$M" | head -n 1 | cut -c1-200 | sed 's/^/    after: /'
	case $(echo "$cap" | grep -a "$M" | sed 's/  / /') in *"$want"*) break ;; esac
	z=$((z + 1))
done
check_has "after the change the stamp is nine hours on (read within a few minutes, the worker looks once a minute)" "$want" "$(echo "$cap" | grep -a "$M" | sed 's/  / /')"
cs "zone back" '/system/clock set time-zone-name=UTC' >/dev/null
check "the worker still has not restarted" "0" "$(restarts)"
kill $DNS_PID 2>/dev/null

# ----------------------------------------------------------------------------------------------
note "part 2: the clock flow on the image"
# What is made old on purpose: rotated files of logd's built-in disk action (retention 7d), and the core's
# history by age (history-retention=1d) with commits made now: after the clock steps two years on, every
# one of them is past its age. A pass that would cut by that clock is what the guard holds, and says so.
# The core's passes run at its start and then hourly, and logd's at its worker's start and then hourly,
# so each look is made by restarting the one being looked at.
LOGDIR=/var/log/flintwall
HOLD=/run/flintwall/clock-held
out=$(cs "retention" '/system/logging/settings set retention=7d' '/system/settings set history-retention=1d')
check_has "logging retention 7d and history retention 1d are committed" "rc=0" "$out"
mk() { # <path> <how many days old, by the box's own clock>
	box "echo r8-clock >$1 && touch -d @\$((\$(date -u +%s) - $2 * 86400)) $1"
}
exists() { box "test -e $1 && echo yes || echo no"; }
health() { fl get /system/health; }
revs() { box 'flint history 2>&1' | grep -c '"rev"'; }
files() { echo "$(exists "$LOGDIR/log.1") $(exists "$LOGDIR/log.2")"; }
logd_restart() {
	box 'rc-service flintwall-logd restart' >/dev/null 2>&1
	_n=0
	until [ "$(fl status /system/logging/settings | grep -c '"logd": "running"')" = 1 ] || [ $_n -ge 30 ]; do sleep 2; _n=$((_n + 1)); done
	sleep 3
}
core_restart() {
	box 'rc-service flintwalld restart' >/dev/null 2>&1
	core_up
	sleep 10
}
alarm_in() { # <seconds>: waits for the retention-held alarm to be raised
	_n=0
	until health | grep -q retention-held || [ $_n -ge $(($1 / 5)) ]; do sleep 5; _n=$((_n + 1)); done
}
commits() { # <n> <tag>: n commits, to give the history rows
	_i=0
	while [ $_i -lt "$1" ]; do
		printf '/system/identity set name=r8c-%s-%s\n/commit message="r8c %s"\n' "$2" "$_i" "$_i"
		_i=$((_i + 1))
	done | box 'flint 2>&1' >/dev/null 2>&1 || true
}

note "control: with the clock right, a rotated file past its retention goes at logd's start"
mk "$LOGDIR/log.3" 10
check "the made file is there" "yes" "$(exists "$LOGDIR/log.3")"
logd_restart
check "control: the rotated log file past its retention is removed (the clock was right, no hold)" "no" "$(exists "$LOGDIR/log.3")"
check "control: the core holds nothing" "no" "$(exists $HOLD)"
check_hasnt "control: no retention alarm" "retention-held" "$(health)"
gap "the DHCP forensic files, the connection log and the audit segments are not made here: no DHCP server is configured on this box, the connection log's files need a week of records and an audit segment seals at 16 MiB; each age cut is held by the same guard (TestEveryAgeCutAsksTheClockGuard and the shard-VM run of r8-clock)"

note "the history, fifteen commits now, and two rotated files made old"
commits 15 a
H0=$(revs)
echo "    history rows: $H0"
check "control: the history has its rows" "yes" "$([ "$H0" -ge 15 ] && echo yes || echo no)"
mk "$LOGDIR/log.2" 10
mk "$LOGDIR/log.1" 9
check "the files are made, 10 and 9 days old" "yes yes" "$(files)"

note "the clock set two years on"
REAL=$(date -u +%s)
FUT=$((REAL + 2 * 365 * 86400))
fl /system/clock action set time="$(date -u -d @$FUT '+%Y-%m-%dT%H:%M:%SZ')" force=yes | tail -n 2 | cut -c1-200
sleep 20
echo "    the box's clock: $(box 'date -u +%FT%TZ')"
check_has "the box's clock is two years on" "$(date -u -d @$FUT +%Y)" "$(box 'date -u +%Y')"
n=0
until [ "$(exists $HOLD)" = yes ] || [ $n -ge 30 ]; do sleep 4; n=$((n + 1)); done
check "the core's hold file is there, for logd" "yes" "$(exists $HOLD)"
logd_restart
check "logd, started under the hold, keeps both files" "yes yes" "$(files)"

note "a restart of the core in the same boot (its first pass finds every commit past its age)"
pid0=$(box 'pidof flintwalld')
core_restart
check_hasnt "control: the core is a new process" "$pid0" "$(box 'pidof flintwalld')"
check "the hold is still there after the restart" "yes" "$(exists $HOLD)"
alarm_in 120
check_has "the retention-held alarm is raised" "retention-held" "$(health)"
check_has "and names the history" "the history" "$(health)"
check "the history was not cut: its rows are all still there" "yes" "$([ "$(revs)" -ge "$H0" ] && echo yes || echo no)"
logd_restart
check "logd keeps the files after the core's restart" "yes yes" "$(files)"
check "and has not restarted by itself" "0" "$(restarts)"

note "a reboot of the box, the hardware clock still two years on and no time source (four rotated files, so logd's own rule holds before the core's file is made)"
mk "$LOGDIR/log.3" 8
mk "$LOGDIR/log.4" 8
box 'hwclock -w 2>&1; sync' >/dev/null 2>&1
expect_new_boot
box 'reboot' >/dev/null 2>&1
wait_ssh 300 || fail "the box did not come back"
wait_settled
echo "    the box's clock after the reboot: $(box 'date -u +%FT%TZ')"
core_up
check_has "control: the clock is still two years on after the reboot" "$(date -u -d @$FUT +%Y)" "$(box 'date -u +%Y')"
n=0
until [ "$(exists $HOLD)" = yes ] || [ $n -ge 30 ]; do sleep 4; n=$((n + 1)); done
check "the hold is there after a reboot (a start with the clock far past the last time it was right)" "yes" "$(exists $HOLD)"
alarm_in 150
check_has "the retention-held alarm is raised after the reboot" "retention-held" "$(health)"
check "the history is not cut after the reboot" "yes" "$([ "$(revs)" -ge "$H0" ] && echo yes || echo no)"
echo "    after the reboot: log.1 $(exists $LOGDIR/log.1), log.2 $(exists $LOGDIR/log.2), log.3 $(exists $LOGDIR/log.3), log.4 $(exists $LOGDIR/log.4)"
check "the four files made old are still there (logd's worker started before the core's hold, and held them by its own rule)" "yes yes yes yes" "$(files) $(exists $LOGDIR/log.3) $(exists $LOGDIR/log.4)"
logd_restart
check "logd restarted under the core's hold keeps them" "yes yes yes yes" "$(files) $(exists $LOGDIR/log.3) $(exists $LOGDIR/log.4)"

note "the clock put right: the hold ends, the alarm clears at the next pass, and logd's cut goes through"
fl /system/clock action set time="$(date -u -d @$(date -u +%s) '+%Y-%m-%dT%H:%M:%SZ')" force=yes | tail -n 2 | cut -c1-200
n=0
until [ "$(exists $HOLD)" = no ] || [ $n -ge 30 ]; do sleep 4; n=$((n + 1)); done
check "the hold's file is gone once the clock is right" "no" "$(exists $HOLD)"
core_restart
n=0
until ! health | grep -q retention-held || [ $n -ge 24 ]; do sleep 5; n=$((n + 1)); done
check_hasnt "the alarm is cleared by the next pass" "retention-held" "$(health)"
box "rm -f $LOGDIR/log.3 $LOGDIR/log.4"
logd_restart
check "with the hold gone, the files past their retention go (so only the hold kept them before)" "no no" "$(files)"
results

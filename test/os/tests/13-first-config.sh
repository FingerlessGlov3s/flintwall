#!/bin/sh
# The first config, and the core at boot with its firewall on (A-99). On IPv4 and IPv6, read from the
# kernel and from captures on the lab's own bridges. Each deny has a control beside it, showing the same
# probe getting through once what's being tested is out of the way.
#
#   eth1, vmbr902   the management port
#   eth0, vmbr90    another port
#   eth2, vmbr903   another, with a test host in a namespace behind it
#   eth3, vmbr904   another, with a test host in a namespace behind it
#
# Only for the lab's VM: it reinstalls that VM, and breaks its firewall on purpose. The two new bridges
# and the namespaces are made here, reach nothing else, and go at the end.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start

MGMT4=10.92.0.11
MGMT6=2001:db8:92::11
PROBE4=10.92.0.99
PROBE6=2001:db8:92::99
OTHER4=10.90.0.11
OTHER6=2001:db8:90::11
L4=10.93.0.2
L6=2001:db8:93::2
R4=10.94.0.2
R6=2001:db8:94::2
PW=$(test_password)
NAME=fw-first
# Root, by key, through the management port. The harness turns root's login on through admin's CLI
# after each fresh first config (A-300), and sshd keeps it while the core is down or broken.
BOX=$MGMT4
CAP=$WORK/cap
mkdir -p "$CAP"

ns() {
	_n=$1
	shift
	ip netns exec "$_n" "$@"
}
host_on() { # namespace, bridge, address, gateway, address6, gateway6
	ip netns del "$1" 2>/dev/null
	ip link del "v$1" 2>/dev/null
	# A bridge that's already there is the lab's, such as a runner's, with a NIC to the box on it: it
	# stays. One made here goes at the end.
	ip link show "$2" >/dev/null 2>&1 || {
		ip link add "$2" type bridge
		ip link set "$2" up
		MADE_BRIDGES="${MADE_BRIDGES:-} $2"
	}
	ip netns add "$1"
	ip link add "v$1" type veth peer name "h$1"
	ip link set "v$1" master "$2" up
	ip link set "h$1" netns "$1" name eth0
	ns "$1" ip link set lo up
	ns "$1" ip link set eth0 up
	ns "$1" ip addr add "$3/24" dev eth0
	ns "$1" ip route add default via "$4"
	ns "$1" ip -6 addr add "$5/64" dev eth0 nodad
	ns "$1" ip -6 route add default via "$6"
}
lab_up() {
	host_on fwt-l vmbr903 "$L4" 10.93.0.11 "$L6" 2001:db8:93::11
	host_on fwt-r vmbr904 "$R4" 10.94.0.11 "$R6" 2001:db8:94::11
	ip -6 addr add 2001:db8:90::1/64 dev vmbr90 nodad 2>/dev/null
	# The watcher has its own source address. sshd's own penalties count connections that never log in,
	# per source, and they'd shut out the logins this test makes.
	ip addr add "$PROBE4/24" dev vmbr902 2>/dev/null
	ip -6 addr add "$PROBE6/64" dev vmbr902 nodad 2>/dev/null
}
lab_down() {
	for n in fwt-l fwt-r; do
		ip netns del "$n" 2>/dev/null
		ip link del "v$n" 2>/dev/null
	done
	for br in ${MADE_BRIDGES:-}; do
		ip link del "$br" 2>/dev/null
	done
	MADE_BRIDGES=
	ip -6 addr del 2001:db8:90::1/64 dev vmbr90 2>/dev/null
	ip addr del "$PROBE4/24" dev vmbr902 2>/dev/null
	ip -6 addr del "$PROBE6/64" dev vmbr902 2>/dev/null
	qm set "$VMID" --delete net2 >/dev/null 2>&1
	qm set "$VMID" --delete net3 >/dev/null 2>&1
}

# The ports as this test found them. The port-name section swaps net0 and net1, and whatever ends this
# test, a failure, results, or a kill, they go back, so the next test's box has its management port on
# its own network. The VM is stopped to do it, as a running VM's NICs can't be swapped by MAC.
ORIG_NET0=$(qm config "$VMID" | sed -n 's/^net0: //p')
ORIG_NET1=$(qm config "$VMID" | sed -n 's/^net1: //p')
ports_back() {
	[ -n "$ORIG_NET0" ] && [ -n "$ORIG_NET1" ] || return 0
	if [ "$(qm config "$VMID" | sed -n 's/^net0: //p')" != "$ORIG_NET0" ] || [ "$(qm config "$VMID" | sed -n 's/^net1: //p')" != "$ORIG_NET1" ]; then
		echo "putting net0 and net1 back as they were"
		qm stop "$VMID" >/dev/null 2>&1
		wait_stopped 30
		qm set "$VMID" --net0 "$ORIG_NET0" --net1 "$ORIG_NET1" >/dev/null
	fi
}
trap 'ports_back; lab_down; vm_unlock' EXIT
trap 'exit 1' INT TERM HUP

qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
lab_up
qm set "$VMID" --net2 "virtio,$(lab_bridge vmbr903)" --net3 "virtio,$(lab_bridge vmbr904)" >/dev/null

pb() { box "$@"; }
pb6() { ssh $SSH_OPTS "root@$MGMT6" "$@"; }
token() { echo "echo TOKEN\$((40+2))"; }
# admin's password, into the CLI: the box's name with the core up, or the rescue set's word without it.
pw_cli() { pw_ssh "$1" "$PW" '/system/identity get name' 2>&1; }
# fl <flint command>...: one session of them, on the box.
fl() {
	_cmds=""
	for _c in "$@"; do _cmds="$_cmds '$_c'"; done
	pb "printf '%s\n' $_cmds | flint"
}
banner_of() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/${2:-22} && head -c 7 <&3" 2>/dev/null; }
wait_port() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "${1:-120}" ]; do
		[ "$(banner_of "$MGMT4")" = SSH-2.0 ] && return 0
		sleep 1
	done
	return 1
}
core_says() { pb /usr/libexec/flintwall/core-state 2>&1; }
wait_core() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "${1:-60}" ]; do
		_says=$(core_says)
		[ -z "$_says" ] && return 0
		# A refusal is not "not yet": a login that is refused once a second feeds sshd's per-source
		# penalties until it shuts the runner out. Stop at the first one.
		case "$_says" in *"Permission denied"*)
			fail "root is refused while waiting for the core: $_says"
			return 1
			;;
		esac
		sleep 1
	done
	fail "the core hasn't taken over: $(core_says)"
	return 1
}
# After a boot that applies a first config with no root login (OS13-ROOTRACE-1): sshd starts with the
# login the core before it wrote, so root can log in for about a second, until the core's boot apply
# writes the running config's. This waits for admin's CLI to read root-login as no or key, which comes
# after that apply, then turns root's login on as a fresh first boot does.
wait_root_login_settled() { # seconds
	_t=$(date +%s)
	_rl=
	while [ $(($(date +%s) - _t)) -lt "${1:-120}" ]; do
		_rl=$(admin '/system/service/ssh get root-login' 2>/dev/null)
		case "$_rl" in no | key) break ;; esac
		_rl=
		sleep 2
	done
	[ -n "$_rl" ] || {
		fail "admin's CLI never read root-login as no or key after the boot"
		return 1
	}
	if [ "$_rl" = no ]; then
		pass "control: before root's login is turned on, the core's apply has put it off: $_rl"
	else
		pass "root-login already reads $_rl: a login was refused first and turned it on"
	fi
	root_login_on 60 || return 1
	check "root-login reads key once root's login is turned on" key "$(admin '/system/service/ssh get root-login' 2>/dev/null)"
}
reboot_wait() {
	serial_mark "${1:-reboot}"
	pb reboot 2>/dev/null
	sleep 8
	wait_port || fail "no SSH after: ${1:-reboot}"
	wait_ssh 120 || fail "root doesn't log in after: ${1:-reboot}"
}
tables() { pb 'nft list tables' | sort | tr '\n' ' ' | sed 's/ $//'; }
table_hash() { pb 'nft list table inet flintwall' | sed -E 's/packets [0-9]+ bytes [0-9]+/packets X bytes X/g' | sha256sum | cut -d' ' -f1; }
running_rev() { pb 'flint whoami-status' | sed -n 's/.*"running": *\([0-9]*\).*/\1/p'; }
config_hash() { pb 'flint export json' | sha256sum | cut -d' ' -f1; }
with_root_writable() {
	_be=$(pb "awk '\$2 == \"/\" { print \$1 }' /proc/mounts")
	pb "zfs set readonly=off $_be; mount -o remount,rw /; $1; mount -o remount,ro /; zfs set readonly=on $_be"
}

# A capture's own file is what's read, so "nothing arrived" is something that could have failed.
cap_start() { # name, interface, filter, [namespace]
	rm -f "$CAP/$1.pcap"
	if [ -n "${4:-}" ]; then
		ns "$4" tcpdump -U -q -n -i "$2" -w "$CAP/$1.pcap" "$3" >/dev/null 2>&1 &
	else
		tcpdump -U -q -n -i "$2" -w "$CAP/$1.pcap" "$3" >/dev/null 2>&1 &
	fi
	echo $! >"$CAP/$1.pid"
	sleep 1
}
cap_count() { # name: how many packets it caught
	sleep 1
	kill "$(cat "$CAP/$1.pid")" 2>/dev/null
	sleep 0.5
	tcpdump -r "$CAP/$1.pcap" -n 2>/dev/null | wc -l
}
OTHER_FILTER="tcp src port 22 and (host $OTHER4 or host $OTHER6)"
ACROSS_FILTER="(src host $L4 or src host $L6) and (icmp or icmp6 or tcp) and not icmp6[0] == 135 and not icmp6[0] == 136"

other_up() { pb "ip link set eth0 up; ip addr replace $OTHER4/24 dev eth0; ip -6 addr replace $OTHER6/64 dev eth0 nodad; sleep 2"; }
ports_up() { pb "ip link set eth2 up; ip link set eth3 up; ip addr replace 10.93.0.11/24 dev eth2; ip addr replace 10.94.0.11/24 dev eth3; ip -6 addr replace 2001:db8:93::11/64 dev eth2 nodad; ip -6 addr replace 2001:db8:94::11/64 dev eth3 nodad; sleep 2"; }

other_refused() { # what
	cap_start other vmbr90 "$OTHER_FILTER"
	_b4=$(banner_of "$OTHER4")
	_b6=$(banner_of "$OTHER6")
	_p4=$(pw_cli "$OTHER4")
	_p6=$(pw_cli "$OTHER6")
	_k4=$(ssh $SSH_OPTS "root@$OTHER4" "$(token)" 2>&1)
	check "$1: no banner on another port, IPv4" "" "$_b4"
	check "$1: no banner on another port, IPv6" "" "$_b6"
	check_hasnt "$1: no password login there, IPv4" "$NAME" "$_p4"
	check_hasnt "$1: no password login there, IPv6" "$NAME" "$_p6"
	check_hasnt "$1: no key login there, IPv4" TOKEN42 "$_k4"
	check "$1: the capture on that bridge saw nothing from port 22" 0 "$(cap_count other)"
}
mgmt_works() { # what
	check "$1: root's key logs in on the management port, IPv4" TOKEN42 "$(pb "$(token)" 2>&1)"
	check "$1: root's key logs in on the management port, IPv6" TOKEN42 "$(pb6 "$(token)" 2>&1)"
	sleep 2
	case "$(pw_cli "$MGMT4")" in
	*"$NAME"* | *"isn't answering"*) pass "$1: admin's password logs in to the CLI on the management port" ;;
	*) fail "$1: admin's password doesn't log in on the management port: $(pw_cli "$MGMT4" | tail -1 | cut -c1-120)" ;;
	esac
}
across_try() { # prints how many packets of a small burst reached the far host
	cap_start across eth0 "$ACROSS_FILTER" fwt-r
	ns fwt-l ping -c 3 -i 0.2 -W 1 "$R4" >/dev/null 2>&1
	ns fwt-l ping -6 -c 3 -i 0.2 -W 1 "$R6" >/dev/null 2>&1
	ns fwt-l timeout 2 bash -c "exec 3<>/dev/tcp/$R4/9" 2>/dev/null
	ns fwt-l timeout 2 bash -c "exec 3<>/dev/tcp/$R6/9" 2>/dev/null
	cap_count across
}

# Across a boot: a new connection to the management port a few times a second, from an address of its
# own. A connection is the kernel's answer, which is what the firewall decides. Once one has worked, each
# failure is a moment the box was shut.
cat >"$CAP/watch.py" <<'EOF'
import socket, sys, time
addr, source, seconds, out = sys.argv[1], sys.argv[2], float(sys.argv[3]), sys.argv[4]
family = socket.AF_INET6 if ":" in addr else socket.AF_INET
start = time.time()
first, fails, tries = None, 0, 0
while time.time() - start < seconds:
    t = time.time()
    ok = False
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(0.8)
        s.bind((source, 0))
        s.connect((addr, 22))
        ok = True
        s.close()
    except OSError:
        pass
    if ok and first is None:
        first = t - start
    if first is not None:
        tries += 1
        fails += 0 if ok else 1
    time.sleep(max(0, 0.25 - (time.time() - t)))
with open(out, "w") as f:
    print(tries, fails, round(first or -1, 1), file=f)
EOF
watch_start() { # address, source, seconds, name
	python3 "$CAP/watch.py" "$1" "$2" "$3" "$CAP/$4.txt" &
}
watch_tries() { cut -d' ' -f1 "$CAP/$1.txt"; }
watch_fails() { cut -d' ' -f2 "$CAP/$1.txt"; }

# Traffic at the other port and across the box, for this many seconds, while a boot happens.
traffic() {
	_end=$(($(date +%s) + $1))
	while [ "$(date +%s)" -lt "$_end" ]; do
		timeout 0.4 bash -c "exec 3<>/dev/tcp/$OTHER4/22" 2>/dev/null
		timeout 0.4 bash -c "exec 3<>/dev/tcp/$OTHER6/22" 2>/dev/null
		ns fwt-l ping -c 1 -W 1 "$R4" >/dev/null 2>&1
		ns fwt-l ping -6 -c 1 -W 1 "$R6" >/dev/null 2>&1
		ns fwt-l timeout 0.4 bash -c "exec 3<>/dev/tcp/$R4/9" 2>/dev/null
		ns fwt-l timeout 0.4 bash -c "exec 3<>/dev/tcp/$R6/9" 2>/dev/null
	done
}

# A session that prints a tick each second, by the box's clock, as the lab's clocks don't agree. The loop
# has some overhead, so a second can pass with none: what matters is the longest gap. Each pattern has a
# bracket, as + would be a regex, and so a pattern can't match the command carrying it.
now() { pb 'date +%s'; }
session() { ssh $SSH_OPTS "root@$2" 'while :; do date +%s; sleep 1; done' >"$1" 2>/dev/null & }
sessions_stop() { pb 'pkill -f "date [+]%s"; true' 2>/dev/null; }
ticks() { awk -v a="$2" -v b="$3" '$1 >= a && $1 <= b' "$1" | sort -u | wc -l; }
# through <what> <file> <from> <to>: ticks all through that span, with no gap of more than 2 s.
through() {
	_gap=$(awk -v a="$3" -v b="$4" 'BEGIN { p = a; m = 0 } $1 >= a && $1 <= b { if ($1 - p > m) m = $1 - p; p = $1 } END { if (b - p > m) m = b - p; print m }' "$2")
	_n=$(ticks "$2" "$3" "$4")
	if [ "$_gap" -le 2 ] && [ "$_n" -ge 2 ]; then pass "$1: $_n ticks in $(($4 - $3)) s, the longest gap $_gap s"; else fail "$1: $_n ticks in $(($4 - $3)) s, the longest gap $_gap s"; fi
}

note "a fresh install, with a password and a key, which the harness reaches admin by (A-460)"
cat >"$WORK/answer.conf" <<EOF
answer-version=1
action=install
wipe=yes
on-success=poweroff
disks=/dev/sda
hostname=fw-first
serial=ttyS0,115200n8
mgmt-port=mac:$(mac_of net1)
mgmt-ipv4=$MGMT4/24
mgmt-ipv6=$MGMT6/64
admin-password-hash=$(test_password_hash)
admin-ssh-key=$(pubkey)
EOF
install_box "$WORK/answer.conf" "first config" || {
	lab_down
	results
}
to_real_boot_order

note "the first boot, watched from outside: is the management port ever shut once it has answered?"
watch_start "$MGMT4" "$PROBE4" 75 first4
W4=$!
watch_start "$MGMT6" "$PROBE6" 75 first6
W6=$!
cold_boot "first boot"
# The core's own boot step says its firewall is in (A-845): the kernel's console no longer shows its
# warning-level lines, and the step comes from the apply itself.
serial_wait 'Firewall loaded|ALARM' 120 >/dev/null || fail "the boot never said how the core did"
check_has "the boot says the core took over" "[  ok   ] Firewall loaded" "$(serial_since)"
wait "$W4" "$W6"
check "the first boot, IPv4: no failed attempt once it had answered" 0 "$(watch_fails first4)"
check "the first boot, IPv6: no failed attempt once it had answered" 0 "$(watch_fails first6)"
[ "$(watch_tries first4)" -gt 20 ] && pass "from real attempts: $(watch_tries first4), and $(watch_tries first6) on IPv6" || fail "too few attempts to mean anything: $(watch_tries first4)"
[ "$(watch_tries first6)" -gt 20 ] || fail "too few attempts on IPv6: $(watch_tries first6)"
wait_port || fail "no SSH"
# After the watch, as turning root's login on reloads sshd.
first_boot_root 150 || {
	lab_down
	results
}

note "what the kernel has"
wait_core 30
check "the core's table, and not the fixed one" "table inet flintwall" "$(tables)"
args=$(pb 'tr "\0" " " </proc/$(pidof flintwalld)/cmdline')
echo "$args"
check_hasnt "it has its firewall on" "no-firewall" "$args"
check_has "it was given the first config" "--first-config=" "$args"
check_has "and its IP database's own dataset" "--ip-database-dir=/var/lib/flintwall/ip-database" "$args"
check_has "the image's build doesn't even have that flag (A-89)" "not defined" "$(pb 'flintwalld --no-firewall 2>&1 | head -1')"
check_has "it's in its runlevel" flintwalld "$(pb 'ls /etc/runlevels/default')"
listing=$(pb 'nft list table inet flintwall')
check_has "the management zone's set holds the port" '"eth1"' "$(pb 'nft list set inet flintwall z_management' 2>&1)"
check_has "the input hook drops by default" "hook input priority filter; policy drop;" "$listing"
check_has "the forward hook drops by default" "hook forward priority filter; policy drop;" "$listing"
check_has "and SSH is what the zone opens" "tcp dport 22" "$listing"
check "forwarding is off, IPv4" 0 "$(pb cat /proc/sys/net/ipv4/ip_forward)"
check "forwarding is off, IPv6" 0 "$(pb cat /proc/sys/net/ipv6/conf/all/forwarding)"
check "the name from the answer stands" fw-first "$(pb hostname)"
check "the core left the port's address alone, IPv4" "$MGMT4/24" "$(pb "ip -4 -o addr show dev eth1" | awk '{ print $4 }')"
check_has "and IPv6" "$MGMT6/64" "$(pb "ip -6 -o addr show dev eth1 scope global")"
check_has "the other ports are still down" DOWN "$(pb 'ip -br link show eth0')"
check "and it's sealed, with the firewall in" 1 "$(pb cat /proc/sys/kernel/modules_disabled)"

note "what's in the core's own store"
check "two revisions running: the first config, and the harness's root login" 2 "$(running_rev)"
check_has "the first came from the first config" first-config "$(pb 'cat /config/config/commits/00000001.commit.json')"
check_has "the second is the harness's" "test harness" "$(pb 'cat /config/config/commits/00000002.commit.json')"
check_has "with the first user, from the installer's key (A-460)" admin "$(pb 'flint get /system/user')"
check_has "with the zone in it" management "$(pb 'flint get /firewall/zone')"
check "the file records the port" eth1 "$(pb cat /config/bootstrap/management-name)"

note "the box CA and the management certificate exist on a fresh install, from the port's own addresses (the installer's address rows)"
# Since the management port is in the model (A-5131) the installer's static addresses are ordinary /ip/address
# rows on the port, with the installer's comment, and the port has its own /interface/ethernet row (A-5190).
# The CA and the certificate's names come from the port's addresses. The control is the rows themselves:
# exactly the two addresses the install was given, each said to be the installer's. A config with none, or
# with someone else's, fails it.
ADDRS13=$(pb 'flint get /ip/address 2>&1; flint get /ipv6/address 2>&1' | tr -d '\r')
check "control: the config's address rows are the installer's two, exactly" "$MGMT4/24 $MGMT6/64" "$(printf '%s\n' "$ADDRS13" | grep -o '"address": *"[^"]*"' | sed 's/.*"\([^"]*\)"$/\1/' | sort | tr '\n' ' ' | sed 's/ $//')"
check "and both say they are the installer's" 2 "$(printf '%s\n' "$ADDRS13" | grep -c "management port, from the installer's record")"
check_has "and the port has its ethernet row" eth1 "$(pb 'flint get /interface/ethernet 2>&1')"
t0=$(date +%s)
while [ $(($(date +%s) - t0)) -lt 60 ]; do
	[ "$(pb 'flint status /system/certificate/authority 2>&1' | grep -c '"fingerprint": *"[0-9A-Fa-f:]\{20,\}"')" = 1 ] && break
	sleep 2
done
ca=$(pb 'flint status /system/certificate/authority 2>&1')
echo "$ca" | grep -E 'fingerprint|differs-from-config|constrained|permitted' | head -8
check "the box CA has a fingerprint" 1 "$(echo "$ca" | grep -c '"fingerprint": *"[0-9A-Fa-f:]\{20,\}"')"
check_hasnt "the CA status doesn't say there's none" "no CA yet" "$ca"
check_has "and says the CA is what the settings describe" '"differs-from-config": "no"' "$ca"
mc=$(pb 'flint status /system/certificate/management 2>&1')
echo "$mc" | grep -E '"state"|issuer|names' | head -8
check_has "the management certificate is ok" '"state": "ok"' "$mc"
check_has "its names have the host name" fw-first "$mc"
check_has "its names have the port's IPv4 address" "$MGMT4" "$mc"
check_has "and its IPv6 address" "$MGMT6" "$mc"
check_hasnt "and not the address of a port that is not the management port" "$OTHER4" "$mc"
check "no web-certificate-unusable alarm" 0 "$(pb 'flint get /system/health 2>&1' | grep -c web-certificate-unusable)"
check_has "control: the health read is real, it names the alarms it has" "id" "$(pb 'flint get /system/health 2>&1' | head -20)"

note "the web process holds itself down (seccomp filter mode 2) and serves a login page on both families"
wp=$(pb 'pidof flintwall-web' | awk '{print $1}')
check "the web process runs, one pid" 1 "$(echo "$wp" | grep -c '^[0-9][0-9]*$')"
check "the web process has a seccomp filter (mode 2)" 2 "$(pb "sed -n 's/^Seccomp:[[:space:]]*//p' /proc/${wp:-0}/status")"
check "and no new privileges" 1 "$(pb "sed -n 's/^NoNewPrivs:[[:space:]]*//p' /proc/${wp:-0}/status")"
check_hasnt "control: the core is not under a seccomp filter, so the reading means something" "2" "$(pb "sed -n 's/^Seccomp:[[:space:]]*//p' /proc/\$(pidof flintwalld | awk '{print \$1}')/status")"
check "the web service answers a request on IPv4 (the login page)" 200 "$(curl -sk -m 10 -o /dev/null -w '%{http_code}' "https://$MGMT4/")"
check "and on IPv6" 200 "$(curl -sk -m 10 -o /dev/null -w '%{http_code}' "https://[$MGMT6]/")"
check "control: a port nothing serves is not an answer" 000 "$(curl -sk -m 5 -o /dev/null -w '%{http_code}' "https://$MGMT4:4431/")"

note "T-LOGIN-1 with the core on: a password, and a wrong one"
mgmt_works "after takeover"
check "admin's password lands in the CLI, IPv6" "$NAME" "$(pw_cli "$MGMT6")"
sleep 6
check_has "a wrong password is refused by sshd, IPv4" "Permission denied" "$(pw_ssh "$MGMT4" "not-$PW" '/system/identity get name' 2>&1)"
sleep 6
check_has "a wrong password is refused by sshd, IPv6" "Permission denied" "$(pw_ssh "$MGMT6" "not-$PW" '/system/identity get name' 2>&1)"
sleep 6
check "ping on the management port, as the fixed table allowed, IPv4" 0 "$(ping -c 1 -W 2 "$MGMT4" >/dev/null 2>&1; echo $?)"
check "and IPv6" 0 "$(ping -6 -c 1 -W 2 "$MGMT6" >/dev/null 2>&1; echo $?)"
pb '/usr/sbin/sshd.pam -p 5556 -o PidFile=/run/test-sshd.pid'
sleep 1
check "a listener on another port is really there, both families" 2 "$(pb 'ss -H -ltn | grep -c :5556')"
check "TCP to another port on the management address is dropped, IPv4" "" "$(banner_of "$MGMT4" 5556)"
check "and IPv6" "" "$(banner_of "$MGMT6" 5556)"

note "from another interface, and between two others, with the kernel's forwarding on by hand"
other_up
other_refused "first config"
ports_up
# The core puts forwarding back as soon as it sees it changed: on a fast host, before the control read
# it (the second node's first run). So the core is held still, with SIGSTOP, while forwarding is on by
# hand and the probe runs. That changes nothing in the kernel: the table under test is the one in force.
pb 'kill -STOP $(pidof flintwalld); sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1'
check "control: the kernel would forward" 1 "$(pb cat /proc/sys/net/ipv4/ip_forward)"
check "control: on both families" 1 "$(pb cat /proc/sys/net/ipv6/conf/all/forwarding)"
check "first config: nothing reached the far host, IPv4 and IPv6" 0 "$(across_try)"
check "control: forwarding was on for the whole probe" "1 1" "$(pb 'cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding' | tr '\n' ' ' | sed 's/ $//')"
pb 'kill -CONT $(pidof flintwalld)'
_t=$(date +%s)
until [ "$(pb cat /proc/sys/net/ipv4/ip_forward)" = 0 ] || [ $(($(date +%s) - _t)) -gt 60 ]; do sleep 2; done
check "the core puts forwarding back as its config says, IPv4" 0 "$(pb cat /proc/sys/net/ipv4/ip_forward)"
check "and IPv6" 0 "$(pb cat /proc/sys/net/ipv6/conf/all/forwarding)"

note "the first config survives a reboot"
hash=$(table_hash)
reboot_wait "first config, reboot"
wait_core 60
check "the same table" "$hash" "$(table_hash)"
check "still two revisions" 2 "$(pb 'ls /config/config/commits/ | grep -c commit.json')"
check "the core's table only" "table inet flintwall" "$(tables)"
mgmt_works "after a reboot"

note "a later config, and the controls for those denies"
# A-128: a change to where management is granted needs a confirm, given here at once
fl 'add /firewall/zone name=other interfaces=eth0 management=ssh' 'add /firewall/zone name=left interfaces=eth2' \
	'add /firewall/zone name=right interfaces=eth3' 'set /ip/settings forward=yes' 'set /ipv6/settings forward=yes' 'commit message=a-later-config confirm=5m' commit-confirm | tail -2 | cut -c1-140
REV_LATER=$(running_rev)
[ "$REV_LATER" -gt 1 ] && pass "there's a later revision: $REV_LATER" || fail "control: expected a later revision"
other_up
ports_up
check "forwarding is on, by commit" 1 "$(pb cat /proc/sys/net/ipv4/ip_forward)"
cap_start other vmbr90 "$OTHER_FILTER"
check "control: with management granted there, that probe gets a banner, IPv4" SSH-2.0 "$(banner_of "$OTHER4")"
check "control: and IPv6" SSH-2.0 "$(banner_of "$OTHER6")"
got=$(cap_count other)
[ "$got" -gt 0 ] && pass "control: and that capture sees it: $got packets" || fail "control: the capture saw nothing, so it means nothing"
sleep 6
check "two zones with no policy between them: nothing reached the far host" 0 "$(across_try)"
fl 'add /firewall/policy from=left to=right default-action=accept' 'add /firewall/policy from=right to=left default-action=accept' 'commit message=let-them-talk' | tail -1 | cut -c1-120
got=$(across_try)
[ "$got" -gt 0 ] && pass "control: with a policy, the same burst arrives: $got packets" || fail "control: nothing arrived even with a policy"
fl "rollback $REV_LATER" | tail -1 | cut -c1-120
check "and without it again, nothing" 0 "$(across_try)"
fl 'unset /firewall/zone other management' 'commit message=no-management-there confirm=5m' commit-confirm | tail -1 | cut -c1-120
other_up
other_refused "a later config, with the grant gone"
LATER=$(running_rev)

note "the firewall's other parts, committed on this image: sealed, so each module has to be here already"
check "control: sealed, so nothing can load now" 1 "$(pb cat /proc/sys/kernel/modules_disabled)"
BEFORE_WIDE=$(running_rev)
pb "cat >/tmp/wide.txt <<'END'
set /firewall/settings flow-offload=software
add /firewall/nat action=masquerade out-zone=right name=wide-masq
add /firewall/nat action=dest-nat in-zone=left protocol=tcp dst-port=8080 to-addresses=$R4 to-ports=80 name=wide-dnat
add /firewall/nat action=redirect in-zone=left protocol=tcp dst-port=8081 to-ports=22 name=wide-redirect
add /firewall/mangle chain=forward action=mark-packet new-packet-mark=wide-mark protocol=tcp name=wide-mark
add /firewall/mangle chain=forward action=change-mss new-mss=clamp-to-pmtu name=wide-mss
add /firewall/rule from=left to=right action=reject protocol=tcp dst-port=7 name=wide-reject
add /firewall/rule from=left to=right action=accept protocol=udp dst-port=53 limit=10/second log=yes log-prefix=wide name=wide-log
add /firewall/policy from=left to=right default-action=accept offload=yes
commit message=the-whole-firewall acknowledge=W-FW-07,W-FW-26,W-FW-41,W-FW-13
END
flint </tmp/wide.txt" 2>&1 | tail -3 | cut -c1-200
wide=$(pb 'nft list table inet flintwall' 2>&1)
[ "$(running_rev)" -gt "$BEFORE_WIDE" ] && pass "the kernel took it, as a new revision: $(running_rev)" || fail "the commit didn't apply"
for what in masquerade "redirect to" "dnat" "reject" "limit rate" "log " "flowtable ft" "flow add @ft" "maxseg size set rt mtu" "meta mark set"; do
	check_has "the kernel's listing has: $what" "$what" "$wide"
done
check "no drift says anything's missing" "" "$(pb 'flint get /system/drift' 2>&1 | grep -i 'chain\|table inet' | head -3)"
check "the core's fine with it" "" "$(core_says)"
got=$(across_try)
[ "$got" -gt 0 ] && pass "and traffic moves through all that: $got packets" || fail "nothing moved with the whole firewall loaded"
fl "rollback $BEFORE_WIDE" | tail -1 | cut -c1-120
check "and back" "" "$(pb 'nft list table inet flintwall' | grep -E 'masquerade|flowtable ft')"

note "a later config is never rewritten: not with another first config there, or a broken one, or none"
LATER=$(running_rev)
hash=$(config_hash)
pb 'sed -i "s/fw-first/fw-overwritten/" /config/bootstrap/first-config.json'
check_has "control: the file does differ" fw-overwritten "$(pb cat /config/bootstrap/first-config.json)"
reboot_wait "another first config"
wait_core 60
check "the same revision" "$LATER" "$(running_rev)"
check "the same config" "$hash" "$(config_hash)"
check "the name in that file wasn't used" fw-first "$(pb hostname)"
pb 'echo "{ broken" >/config/bootstrap/first-config.json'
reboot_wait "a broken first config, with a later one running"
wait_core 60
check "the same revision, with a broken file there" "$LATER" "$(running_rev)"
pb 'rm /config/bootstrap/first-config.json'
reboot_wait "no first config, with a later one running"
wait_core 60
check "the same revision, with no file there" "$LATER" "$(running_rev)"
check "the same config" "$hash" "$(config_hash)"

note "the boot's two windows, with other ports up by config and forwarding on, watched across a whole boot"
fl 'add /ip/address address=10.90.0.11/24 interface=eth0' 'add /ipv6/address address=2001:db8:90::11/64 interface=eth0' \
	'add /ip/address address=10.93.0.11/24 interface=eth2' 'add /ip/address address=10.94.0.11/24 interface=eth3' \
	'add /ipv6/address address=2001:db8:93::11/64 interface=eth2' 'add /ipv6/address address=2001:db8:94::11/64 interface=eth3' \
	'add /interface/ethernet default-name=eth0' 'add /interface/ethernet default-name=eth2' 'add /interface/ethernet default-name=eth3' \
	'commit message=the-other-ports' | tail -2 | cut -c1-200
check_has "control: the core has the other port up" UP "$(pb 'ip -br link show eth0')"

note "Kea, the DHCP server, on the image: a client on the left port gets a lease, and not before"
# The client is ISC dhclient, from a copy of its own: the Proxmox host's AppArmor profile for
# /sbin/dhclient lets it write its lease and pid files only where it keeps them, and run only its own
# script, so the lease file below could stay empty with a lease given. A copy elsewhere isn't confined.
# What's on the wire is read as well, so a client that sent nothing can't pass the control. DHCPv4
# only: the DHCPv6 server isn't covered here.
# A runner VM has no ISC dhclient, as Alpine no longer ships it: there, BusyBox's udhcpc, whose script
# writes down the address it was given, and changes nothing else.
DHCLIENT=$CAP/dhclient-test
if command -v dhclient >/dev/null 2>&1; then
	cp "$(command -v dhclient)" "$DHCLIENT" && pass "control: this host has dhclient"
elif command -v udhcpc >/dev/null 2>&1; then
	DHCLIENT=udhcpc
	cat >"$CAP/udhcpc.script" <<EOF
#!/bin/sh
[ "\$1" = bound ] && echo "\$ip" >$CAP/udhcpc.lease
exit 0
EOF
	chmod 755 "$CAP/udhcpc.script"
	pass "control: this host has udhcpc"
else
	fail "this host has no dhclient, so nothing below can get a lease: apt install isc-dhcp-client"
fi
dhcp_try() { # prints the address a client in fwt-l was offered, if any. -sf: the namespace's own address stays
	rm -f "$CAP/kea.leases" "$CAP/udhcpc.lease"
	cap_start dhcp vmbr903 "udp and (port 67 or port 68)"
	if [ "$DHCLIENT" = udhcpc ]; then
		# Asks for 18 s at most, quits once bound, and releases the lease as it goes, as dhclient -r does
		ns fwt-l timeout 25 udhcpc -f -q -n -R -t 6 -T 3 -i eth0 -s "$CAP/udhcpc.script" >"$CAP/dhclient.out" 2>&1
	else
		ns fwt-l timeout 25 "$DHCLIENT" -1 -4 -lf "$CAP/kea.leases" -pf "$CAP/dhclient.pid" -sf /bin/true eth0 >"$CAP/dhclient.out" 2>&1
		ns fwt-l "$DHCLIENT" -r -4 -lf "$CAP/kea.leases" -pf "$CAP/dhclient.pid" -sf /bin/true eth0 >/dev/null 2>&1
	fi
	sleep 1
	kill "$(cat "$CAP/dhcp.pid")" 2>/dev/null
	sleep 0.5
	[ "$DHCLIENT" != udhcpc ] || {
		tail -1 "$CAP/udhcpc.lease" 2>/dev/null
		return
	}
	sed -n 's/^ *fixed-address \([0-9.]*\);/\1/p' "$CAP/kea.leases" 2>/dev/null | tail -1
}
# dhcp_seen <port>: how many packets were sent from that port, 68 the client's and 67 the server's.
dhcp_seen() { tcpdump -r "$CAP/dhcp.pcap" -n "udp src port $1" 2>/dev/null | wc -l; }
check "control: with no DHCP server, the client gets nothing" "" "$(dhcp_try)"
seen=$(dhcp_seen 68)
[ "$seen" -gt 0 ] && pass "control: and the client did ask, on the wire: $seen packets" || fail "the client sent nothing, so a lease below couldn't be read: $(tail -3 "$CAP/dhclient.out" | tr '\n' ' ')"
check "and nothing answered it" 0 "$(dhcp_seen 67)"
check "and no Kea runs" "" "$(pb 'pidof kea-dhcp4')"
fl 'add /ip/pool name=leftpool ranges=10.93.0.100-10.93.0.149' 'add /ip/dhcp-server/network address=10.93.0.0/24 dns-server=192.0.2.53' \
	'add /ip/dhcp-server name=left interface=eth2 address-pool=leftpool lease-time=10m' \
	'add /firewall/rule from=left to=self protocol=udp dst-port=67 action=accept name=left-dhcp' \
	'commit message=a-dhcp-server' | tail -2 | cut -c1-200
_t=$(date +%s)
until pb 'pidof kea-dhcp4' >/dev/null 2>&1 || [ $(($(date +%s) - _t)) -gt 30 ]; do sleep 1; done
kea=$(pb 'pidof kea-dhcp4')
[ -n "$kea" ] && pass "kea-dhcp4 runs" || fail "no kea-dhcp4: $(pb 'tail -3 /var/log/flintwalld.log' | cut -c1-200)"
check "as the kea user" kea "$(pb "stat -c %U /proc/$kea")"
check "with only the capabilities it needs, CAP_NET_BIND_SERVICE and CAP_NET_RAW" 0000000000002400 "$(pb "sed -n 's/^CapEff:[[:space:]]*//p' /proc/$kea/status")"
got=$(dhcp_try)
case "$got" in 10.93.0.1[0-4][0-9]) pass "a client on the left port gets a lease from the pool: $got" ;; *)
	fail "no lease from Kea: '$got'"
	echo "the client sent $(dhcp_seen 68) packets, and the server $(dhcp_seen 67). The client said: $(tail -4 "$CAP/dhclient.out" | tr '\n' ' ' | cut -c1-300)"
	pb 'flint /ip/dhcp-server print status 2>&1 | tail -6; tail -15 /run/flintwall/kea/kea-dhcp4.out; grep -o "\"interfaces-config\":[^}]*}" /run/flintwall/kea/kea-dhcp4.conf; ls -l /var/lib/flintwall/kea/' 2>&1 | cut -c1-200
	;;
esac
# Kea's leases are on the state dataset, through the image's link, so a reboot keeps them.
[ -z "$got" ] || check_has "the lease is in Kea's file on the state dataset" "$got" "$(pb 'cat /var/lib/flintwall/kea/kea-leases4.csv')"
check "and that's the state dataset" zroot/data/state "$(pb "df /var/lib/kea/ | awk 'NR == 2 { print \$1 }'")"
# An ordered row has no key, so it's chosen by where, which only the CLI's /path form has: fl's lines,
# starting with a /, are a CLI script. The older form takes an ordered row by its id alone.
out=$(fl '/firewall/rule remove where name=left-dhcp' '/ip/dhcp-server remove left' '/ip/dhcp-server/network remove 10.93.0.0/24' \
	'/ip/pool remove leftpool' '/commit message=no-dhcp-server' 2>&1)
rc=$?
echo "$out" | tail -2 | cut -c1-200
check "the removal committed" 0 "$rc"
check "and the rule is gone" "" "$(pb 'flint get /firewall/rule' 2>&1 | grep -o left-dhcp)"
_t=$(date +%s)
until ! pb 'pidof kea-dhcp4' >/dev/null 2>&1 || [ $(($(date +%s) - _t)) -gt 30 ]; do sleep 1; done
check "with the server removed, no Kea runs" "" "$(pb 'pidof kea-dhcp4')"

cap_start win-other vmbr90 "$OTHER_FILTER"
cap_start win-across eth0 "$ACROSS_FILTER" fwt-r
traffic 70 &
T=$!
sleep 3
serial_mark "the windows"
pb reboot 2>/dev/null
wait "$T"
got_other=$(cap_count win-other)
got_across=$(cap_count win-across)
serial_since | grep -a 'Firewall loaded' | cut -c14-100
check "the boot really happened in that time" 1 "$(serial_since | grep -acF '[  ok   ] Firewall loaded')"
check "open: nothing from port 22 on another port across the boot" 0 "$got_other"
check "open: nothing reached the far host across the boot" 0 "$got_across"
wait_port || fail "no SSH"
wait_core 30

note "shut: the same, watching only from when the box is back up the first time"
watch_after_down() { # address, source, name: waits for no answer, then counts from the first answer on
	python3 - "$1" "$2" "$CAP/$3.txt" <<'EOF' &
import socket, sys, time
addr, source, out = sys.argv[1], sys.argv[2], sys.argv[3]
family = socket.AF_INET6 if ":" in addr else socket.AF_INET
def up():
    try:
        s = socket.socket(family, socket.SOCK_STREAM)
        s.settimeout(0.8)
        s.bind((source, 0))
        s.connect((addr, 22))
        s.close()
        return True
    except OSError:
        return False
deadline = time.time() + 150
while up() and time.time() < deadline:
    time.sleep(0.25)
while not up() and time.time() < deadline:
    time.sleep(0.25)
back = time.time()
tries, fails = 0, 0
while time.time() - back < 45:
    t = time.time()
    tries += 1
    fails += 0 if up() else 1
    time.sleep(max(0, 0.25 - (time.time() - t)))
with open(out, "w") as f:
    print(tries, fails, file=f)
EOF
}
watch_after_down "$MGMT4" "$PROBE4" back4
W4=$!
watch_after_down "$MGMT6" "$PROBE6" back6
W6=$!
sleep 1
serial_mark "the shut window"
pb reboot 2>/dev/null
wait "$W4" "$W6"
cat "$CAP/back4.txt" "$CAP/back6.txt"
check "the core took over in that time" 1 "$(serial_since | grep -acF '[  ok   ] Firewall loaded')"
check "shut: no failed attempt from the first answer on, through the takeover, IPv4" 0 "$(watch_fails back4)"
check "and IPv6" 0 "$(watch_fails back6)"

note "controls for both watchers: they see it when it's real"
wait_core 30
watch_start "$MGMT4" "$PROBE4" 12 shut-control
W4=$!
sleep 3
pb 'nft add table inet t_shut; nft add chain inet t_shut c "{ type filter hook input priority -5; }"; nft add rule inet t_shut c ip saddr '"$PROBE4"' tcp dport 22 ct state new drop; sleep 4; nft delete table inet t_shut'
wait "$W4"
[ "$(watch_fails shut-control)" -gt 0 ] && pass "control: a shut port shows as failed attempts: $(watch_fails shut-control)" || fail "control: the watcher didn't see a shut port"
# A-4384: the stop's own answer is read, not thrown away (a stop refused because the service was still starting
# would leave the core and its web process up and look like a listener left behind), and what was running is kept
# when the listener is still there.
stop_says=$(pb 'rc-service flintwalld stop 2>&1; echo "stop-exit=$?"; nft delete table inet flintwall 2>&1')
echo "$stop_says"
check_has "the core's stop returned success" "stop-exit=0" "$stop_says"
echo "after the stop: $(pb "ps -o pid,stat,args | grep -E 'flintwall(d|-web)' | grep -v grep; ss -H -ltnp | grep -E ':(443|80) '" 2>&1)"
cap_start ctl-other vmbr90 "$OTHER_FILTER"
cap_start ctl-across eth0 "$ACROSS_FILTER" fwt-r
pb 'sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1'
traffic 5
got_other=$(cap_count ctl-other)
got_across=$(cap_count ctl-across)
[ "$got_other" -gt 0 ] && pass "control: with no table, port 22 answers on that capture: $got_other packets" || fail "control: nothing on that capture with no table"
[ "$got_across" -gt 0 ] && pass "control: with no table, traffic crosses: $got_across packets" || fail "control: nothing crossed with no table"
pb 'rc-service flintwalld start >/dev/null 2>&1'
wait_core 30
check "and it's back" "table inet flintwall" "$(tables)"

note "a later commit doesn't disturb a management session"
pb '/usr/sbin/sshd.pam -p 5556 -o PidFile=/run/test-sshd.pid'
check "control: that listener isn't reachable yet" "" "$(banner_of "$MGMT4" 5556)"
session "$CAP/s4" "$MGMT4"
session "$CAP/s6" "$MGMT6"
sleep 5
t0=$(now)
hash=$(table_hash)
fl 'add /firewall/rule from=management to=self protocol=tcp dst-port=5556 action=accept name=later-row' 'commit message=a-commit-in-a-session' | tail -1 | cut -c1-140
sleep 5
t1=$(now)
check "control: the commit changed the table" 1 "$([ "$hash" != "$(table_hash)" ] && echo 1 || echo 0)"
check "control: and it took, as that listener answers now" SSH-2.0 "$(banner_of "$MGMT4" 5556)"
through "IPv4, through the commit" "$CAP/s4" "$t0" "$t1"
through "IPv6, through the commit" "$CAP/s6" "$t0" "$t1"
check "control: a tick was really coming in, as the file grows" 1 "$([ "$(wc -l <"$CAP/s4")" -gt 5 ] && echo 1 || echo 0)"
sessions_stop
sleep 2
t0=$(now)
sleep 4
t1=$(now)
check "control: a stopped session shows no ticks" 0 "$(ticks "$CAP/s4" "$t0" "$t1")"
pb 'kill $(cat /run/test-sshd.pid)'

note "a session from before the core took over keeps going through the takeover"
to_fixed_table() { pb 'rc-service flintwalld stop >/dev/null 2>&1; nft delete table inet flintwall; /usr/libexec/flintwall/net-apply /config/bootstrap/net.conf'; }
to_fixed_table
check "control: only the fixed table now" "table inet flintwall_bootstrap" "$(tables)"
session "$CAP/s4b" "$MGMT4"
session "$CAP/s6b" "$MGMT6"
sleep 3
t0=$(now)
pb 'rc-service flintwalld start >/dev/null 2>&1'
wait_core 30
check "the core took over" "table inet flintwall" "$(tables)"
sleep 3
t1=$(now)
through "IPv4, through the takeover" "$CAP/s4b" "$t0" "$t1"
through "IPv6, through the takeover" "$CAP/s6b" "$t0" "$t1"
sessions_stop
note "kill the core: management stays up, and the box stays closed"
pid=$(pb 'pidof flintwalld')
hash=$(table_hash)
session "$CAP/s4k" "$MGMT4"
sleep 2
serial_mark "the core killed"
t0=$(now)
pb "kill -9 $pid"
serial_wait 'ALARM: the core stopped' 15 >/dev/null && pass "the console was told" || fail "the console wasn't told"
_t=$(date +%s)
new=
until { new=$(pb 'pidof flintwalld') && [ -n "$new" ] && [ "$new" != "$pid" ]; } || [ $(($(date +%s) - _t)) -gt 30 ]; do sleep 1; done
[ -n "$new" ] && [ "$new" != "$pid" ] && pass "its supervisor started it again after $(($(date +%s) - _t)) s" || fail "the core didn't come back"
wait_core 30
check "nothing changed in the kernel" "$hash" "$(table_hash)"
sleep 2
t1=$(now)
through "a session through all of it" "$CAP/s4k" "$t0" "$t1"
sessions_stop
other_refused "the core killed, and back"

note "the core stopped, and staying stopped: the kernel's rules stay, and a login hears about it"
pb 'rc-service flintwalld stop >/dev/null 2>&1'
if pb 'pidof flintwalld' >/dev/null; then fail "control: the core is still running"; else pass "control: the core is gone"; fi
check_has "a login is told" "FLINTWALL ALARM" "$(pb 'sh -l -c true')"
check_has "and what's wrong" "isn't running" "$(pb 'sh -l -c true')"
mgmt_works "the core stopped"
other_refused "the core stopped"
check "and traffic between the others stays denied" 0 "$(across_try)"
pb 'rc-service flintwalld start >/dev/null 2>&1'
wait_core 30
check "control: and a login is quiet once it's back" "" "$(pb 'sh -l -c true')"

# Back to a box that has never committed anything, for what a first boot does when something's wrong.
fresh_store() { pb "$NEVER_COMMITTED"; }
closed_on_the_fixed_table() { # what
	check "$1: only the fixed table" "table inet flintwall_bootstrap" "$(tables)"
	banner=$(pb 'sh -l -c true')
	check_has "$1: a login is told" "FLINTWALL ALARM" "$banner"
	check_has "$1: and that the fixed firewall is in force" "fixed bootstrap firewall" "$banner"
	mgmt_works "$1"
	other_up
	other_refused "$1"
	ports_up
	check "$1: forwarding is off, IPv4" 0 "$(pb cat /proc/sys/net/ipv4/ip_forward)"
	check "$1: and IPv6" 0 "$(pb cat /proc/sys/net/ipv6/conf/all/forwarding)"
	pb 'sysctl -q -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1'
	check "$1: with forwarding on by hand, the fixed table still holds" 0 "$(across_try)"
	pb 'sysctl -q -w net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0'
}

note "a broken first config, at boot: not JSON"
fresh_store
pb 'echo "{ this is not a config" >/config/bootstrap/first-config.json; sync'
reboot_wait "broken first config"
serial_wait 'ALARM: the core stopped' 60 >/dev/null && pass "the console was told the core stopped" || fail "the console wasn't told"
serial_wait 'ALARM: The fixed bootstrap firewall' 90 >/dev/null && pass "and that the fixed firewall is in force" || fail "the console wasn't told about the fixed firewall"
check_has "the log says why" "first config" "$(pb 'grep -a "first config" /var/log/flintwalld.log | tail -1')"
check "nothing was committed" 0 "$(pb 'ls /config/config/commits/ 2>/dev/null | grep -c commit.json')"
closed_on_the_fixed_table "not JSON"

note "a first config the schema refuses, then the same box with it put right"
pb 'rc-service flintwalld stop >/dev/null 2>&1; rc-service flintwalld zap >/dev/null 2>&1; fw-platform first-config eth1 fw-first 2001:db8:92::11/64 | sed "s/\"interfaces\"/\"no-such-field\"/" >/config/bootstrap/first-config.json'
check_has "control: the file has the bad field" no-such-field "$(pb cat /config/bootstrap/first-config.json)"
pb 'core_wait=8 rc-service flintwalld start >/dev/null 2>&1'
sleep 6
check_has "the log names it" no-such-field "$(pb 'grep -a "first config" /var/log/flintwalld.log | tail -1')"
check "still only the fixed table" "table inet flintwall_bootstrap" "$(tables)"
mgmt_works "a refused first config"
pb 'rc-service flintwalld stop >/dev/null 2>&1; rc-service flintwalld zap >/dev/null 2>&1; rm /config/bootstrap/first-config.json; rc-service flintwalld start >/dev/null 2>&1'
# A fresh first config again, with no root login in it: sshd refuses root from here, and wait_ssh turns
# it back on through admin's CLI, as a fresh install's first boot does.
wait_ssh 120 || fail "no root login after the first config put right"
wait_core 60
check "control: with it put right, the core's table only" "table inet flintwall" "$(tables)"
check "control: the first config, then the harness's root login" 2 "$(pb 'ls /config/config/commits/ | grep -c commit.json')"

note "a good first config, and the kernel refuses the firewall: the fixed table stays"
fresh_store
# On the root, as /config can't run a program (A-453). The core runs with only the flags this needs, so
# it leaves login as the last core wrote it, which is what logs in here.
pb "printf '%s\n' '#!/bin/sh' 'case \" \$* \" in *\" -c \"*) ;; *\" -f \"*) cat >/dev/null; echo refused by this test >&2; exit 1 ;; esac' 'exec /usr/sbin/nft \"\$@\"' >/tmp/test-nft"
with_root_writable 'cp /tmp/test-nft /usr/libexec/flintwall/test-nft; chmod 755 /usr/libexec/flintwall/test-nft; echo "command_args=\"--root=/config --first-config=/config/bootstrap/first-config.json --nft=/usr/libexec/flintwall/test-nft\"" >/etc/conf.d/flintwalld'
reboot_wait "the kernel refuses the firewall"
sleep 12
pb 'tail -3 /var/log/flintwalld.log' | cut -c1-200
check "the fixed table stayed" "table inet flintwall_bootstrap" "$(tables)"
check_has "the core says it's in its failsafe state" failsafe "$(pb 'flint whoami-status')"
mgmt_works "the firewall won't load"
other_up
other_refused "the firewall won't load"
with_root_writable 'rm -f /etc/conf.d/flintwalld /usr/libexec/flintwall/test-nft'
reboot_wait "the kernel takes it again"
wait_root_login_settled 120
wait_core 60
check "control: with that gone, the core's table only" "table inet flintwall" "$(tables)"

note "the management port's name changes: the core is held back, rather than shutting the box"
pb poweroff 2>/dev/null
wait_stopped 60
M0=$(qm config "$VMID" | sed -n 's/^net0: virtio=\([^,]*\),.*/\1/p')
M1=$(qm config "$VMID" | sed -n 's/^net1: virtio=\([^,]*\),.*/\1/p')
# Each port's MAC and bridge move together: the same port, on the same network, that the kernel now calls eth0.
qm set "$VMID" --net0 "virtio=$M1,$(lab_bridge vmbr902)" --net1 "virtio=$M0,$(lab_bridge vmbr90)" >/dev/null
cold_boot "the port's name changed"
sleep 8
wait_port || fail "no SSH with the port's name changed"
wait_ssh 120 || fail "root doesn't log in with the port's name changed"
check "the management port is eth0 now" eth0 "$(pb cat /run/flintwall/management-port)"
serial_wait 'ALARM: the management port was eth1' 60 >/dev/null && pass "the console was told" || fail "the console wasn't told"
if pb 'pidof flintwalld' >/dev/null; then fail "the core started anyway"; else pass "the core was held back"; fi
check "the fixed table is in force" "table inet flintwall_bootstrap" "$(tables)"
check_has "on the port really in use" '"eth0"' "$(pb 'nft list table inet flintwall_bootstrap')"
mgmt_works "the port's name changed"
pb poweroff 2>/dev/null
wait_stopped 60 || qm stop "$VMID" >/dev/null
ports_back
check "the ports are back as they were" "$ORIG_NET0 $ORIG_NET1" "$(qm config "$VMID" | sed -n 's/^net0: //p') $(qm config "$VMID" | sed -n 's/^net1: //p')"

note "neither firewall in: the one case A-73 leaves open. It's loud, and only SSH is listening"
cold_boot "back to its own port"
sleep 8
wait_port || fail "no SSH"
wait_ssh 120 || fail "root doesn't log in"
wait_core 60
# A-4384: the stop's own answer is read, not thrown away (a stop refused because the service was still starting
# would leave the core and its web process up and look like a listener left behind), and what was running is kept
# when the listener is still there.
stop_says=$(pb 'rc-service flintwalld stop 2>&1; echo "stop-exit=$?"; nft delete table inet flintwall 2>&1')
echo "$stop_says"
check_has "the core's stop returned success" "stop-exit=0" "$stop_says"
echo "after the stop: $(pb "ps -o pid,stat,args | grep -E 'flintwall(d|-web)' | grep -v grep; ss -H -ltnp | grep -E ':(443|80) '" 2>&1)"
check_has "a login says no firewall is loaded" "NO FIREWALL IS LOADED" "$(pb 'sh -l -c true')"
check "only sshd listens beyond loopback: TCP" "*:22 [::]:22" "$(pb "ss -H -ltn | awk '{ print \$4 }' | grep -vE '^(127\\.0\\.0\\.1|\\[::1\\]):' | sort | tr '\n' ' '" | sed 's/ $//; s/0.0.0.0:22/*:22/')"
check "and only the management port is up" "eth1" "$(pb "for i in eth0 eth1 eth2 eth3; do ip -br link show \$i | grep -q ' UP ' && echo \$i; done | tr '\n' ' '" | sed 's/ $//')"
pb 'rc-service flintwalld start >/dev/null 2>&1'
wait_core 30

# A-2664: a first boot (nothing committed) uses the port it finds by hardware address, whatever the
# kernel calls it. A box with a committed config keeps the held-back case further up. These come last, as the no-port case leaves a box with no way in over the network.
note "a first boot with the management port under another name: the core starts, with admin"
fresh_store
pb poweroff 2>/dev/null
wait_stopped 60 || qm stop "$VMID" >/dev/null
M0=$(qm config "$VMID" | sed -n 's/^net0: virtio=\([^,]*\),.*/\1/p')
M1=$(qm config "$VMID" | sed -n 's/^net1: virtio=\([^,]*\),.*/\1/p')
qm set "$VMID" --net0 "virtio=$M1,$(lab_bridge vmbr902)" --net1 "virtio=$M0,$(lab_bridge vmbr90)" >/dev/null
cold_boot "a first boot under a renamed port"
sleep 8
wait_port || fail "no SSH on a first boot under a renamed port"
# Root's login comes through admin's CLI (first_boot_root), so this reaching it says admin exists.
first_boot_root 150 || fail "admin's CLI can't turn root's login on: no admin user on this first boot"
wait_core 60
check "the management port is eth0 under its new name" eth0 "$(pb cat /run/flintwall/management-port)"
check "the core started, and took over from the fixed table" "table inet flintwall" "$(tables)"
check_has "the first config's zone names the port found" '"eth0"' "$(pb 'cat /config/bootstrap/first-config.json')"
check_hasnt "and not the port's old name" '"eth1"' "$(pb 'cat /config/bootstrap/first-config.json')"
check "the name is recorded" eth0 "$(pb cat /config/bootstrap/management-name)"
check "no alarm from a login" "" "$(pb 'sh -l -c true')"
mgmt_works "a first boot under a renamed port"
pb poweroff 2>/dev/null
wait_stopped 60 || qm stop "$VMID" >/dev/null
ports_back

note "a first boot with no port having the recorded address: admin from the console, the network closed"
cold_boot "back to its own port"
sleep 8
wait_port || fail "no SSH"
wait_ssh 120 || fail "root doesn't log in"
# The committed config from the renamed first boot names eth0, so on its own port the core is held back: SSH is all there is to wait for.
fresh_store
pb poweroff 2>/dev/null
wait_stopped 60 || qm stop "$VMID" >/dev/null
qm set "$VMID" --net1 "$(echo "$ORIG_NET1" | sed 's/virtio=[^,]*/virtio=52:54:00:ee:ff:01/')" >/dev/null
cold_boot "a first boot with no such port"
serial_wait 'ALARM: the management port .* was not found' 150 >/dev/null && pass "the console was told, and how to set the port" || fail "the console wasn't told"
check_has "the alarm says how to set the port" "log in as admin" "$(serial_since)"
serial_wait 'login:' 120 >/dev/null || fail "no login prompt"
sleep 5
# With no network the console login's password prompt can take longer than lib.sh's 10 s (as the lab
# first measured), so this section waits for it.
serial_login() {
	serial_send '\r'
	serial_wait 'login:' 20 >/dev/null || return 1
	serial_send "$ADMIN\r"
	_pw_t=$(serial_wait 'Password:' 90) || return 1
	echo "the password prompt came $_pw_t s after the user name"
	serial_send "$1\r"
}
if serial_root "$PW" "no port, console login"; then pass "admin logs in on the console, and has the shell"; else fail "admin can't log in on the console"; serial_root_exit; fi
serial_send '\rZ=$(grep -c management /config/bootstrap/first-config.json); echo ZONES=$Z-END\r'
serial_wait 'ZONES=[0-9]+-END' 10 >/dev/null
check "the first config has no management zone" 0 "$(serial_since | tr -d '\r' | sed -n 's/.*ZONES=\([0-9]*\)-END.*/\1/p' | tail -1)"
serial_send '\r/usr/libexec/flintwall/core-state; echo STATE$((40+2))\r'
serial_wait 'STATE42' 10 >/dev/null
check_has "the status says the port was not found" "was not found" "$(serial_since)"
serial_send '\rpidof flintwalld >/dev/null && echo CORE$((40+2))-UP\r'
serial_wait 'CORE42-UP' 10 >/dev/null && pass "the core is running" || fail "the core isn't running"
serial_send '\rnft list tables; ip -br link show eth1; echo END$((40+2))\r'
serial_wait 'END42' 10 >/dev/null
check_hasnt "the network is closed: no fixed table" "flintwall_bootstrap" "$(serial_since | tr -d '\r' | grep -a 'table inet')"
check_has "and the port is not up" "DOWN" "$(serial_since | grep -a 'eth1')"
# Left as it is, off: the committed config has no management zone, and the next test finds no box it
# can use and installs one (see the end of this test).
serial_root_exit
qm stop "$VMID" >/dev/null
wait_stopped 60
ports_back
check "the ports are back as they were" "$ORIG_NET0 $ORIG_NET1" "$(qm config "$VMID" | sed -n 's/^net0: //p') $(qm config "$VMID" | sed -n 's/^net1: //p')"

note "tidying up"
pb poweroff 2>/dev/null
wait_stopped 60 || qm stop "$VMID" >/dev/null
ports_back
lab_down
qm config "$VMID" | grep -E '^net'
# The box is left off, installed by this test, with its management port on vmbr902 at $MGMT4, not the
# address the other tests use: the next test's ensure_box finds no box at BOX and installs one.
results

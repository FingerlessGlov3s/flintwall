#!/bin/sh
# An update across the schema-6 removal of the either-port match `port` (T-FW-PORTGONE, on a real image). The box is
# installed from an image built BEFORE it (schema 5, version FROM) and given firewall rules that use `port` in every
# way the migration treats differently, and the config is committed. It is updated to this build's release (GOOD,
# schema 6) through the product's own flow, and each stored row has to read back as the migration's design says:
#   an either-direction port       two rows, NAME-src (src-port) and NAME-dst (dst-port), the same family, both enabled
#   a negated port alone           one row with the negated port on src-port and on dst-port
#   a disabled row                 two rows, both disabled
#   a row with its own src-port    one row, disabled, the port in its comment (never widened)
#   a row with a service           one row, disabled, the port in its comment
# Every row made or disabled carries the comment "Split on upgrade:" and the notice N-FW-2 names it. The kernel's own
# table has the source-port rule and the destination-port rule for IPv4 and for IPv6, nothing for the disabled rows, and
# `port` is refused by the CLI with the way to write it. The expected rows are written out here, not read from the box.
#
# Needs: a prepare of the OLD image as FROM (run-all.sh from a worktree of the older commit, built with VERSION=$FROM,
# then prepare), then the new commit's releases (the updates stage, GOOD) in $WORK/releases. Without the older image
# (the default run) it says so: FROM_IMAGE=1 says that the older image is there.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start
FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
BOX6=${BOX6:-2001:db8:90::11}
need_checks 60
if [ -z "${FROM_IMAGE:-}" ]; then
	skipped "this test installs the image of a build from before the schema-6 removal of port; run it with FROM_IMAGE=1 after a prepare of that image"
fi
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM: run prepare with VERSION=$FROM"; results; }
REL=$WORK/releases
[ -s "$REL/lab.pub" ] && [ -s "$REL/flintwall-$GOOD-x86_64.fwi" ] || { fail "no $REL/lab.pub and flintwall-$GOOD-x86_64.fwi: run the updates stage"; results; }

note "a fresh install of the older image $FROM, with an IPv6 management address"
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" || results
A=zroot/ROOT/fw-$FROM
B=zroot/ROOT/fw-$GOOD
check "on $FROM, installed from its image" "$A" "$(root_now)"

STAGE=/var/lib/flintwall/staging
FILE=flintwall-$GOOD-x86_64.fwi
ACK=W-BAK-1,W-UPDATE-TRIAL
cli() { box "flint $* 2>&1; echo rc=\$?"; }
session() { box 'flint 2>&1; echo rc=$?'; }
state() { box 'flint status /system/update 2>&1' | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
wait_state() { # <state prefix> <seconds>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		case $(state) in "$1"*) return 0 ;; esac
		sleep 3
	done
	return 1
}
# rule <name> <field>: a rule row's field as the CLI prints it bare, found by its name
rule() { box "flint /firewall/rule get where name=$1 $2 2>&1" | tr -d '\r' | head -1; }
rule6() { ADMIN_ADDR=$BOX6 admin "/firewall/rule get where name=$1 $2" 2>&1 | tr -d '\r' | head -1; }
chain() { box "nft list chain inet flintwall pair_$1 2>&1"; }
# n <text> <pattern>: the lines of a chain's text that have the pattern, counted here
n() { printf '%s\n' "$1" | grep -a -c -E -- "$2"; }

note "the config, in the older words: zones, and rules that use port"
out=$(printf '%s\n' \
	'/firewall/zone add name=left interfaces=eth1' \
	'/firewall/zone add name=right interfaces=eth2' \
	'/firewall/rule add name=dns-either from=left to=right protocol=udp port=53 action=accept' \
	'/firewall/rule add name=ntp6-either from=left to=right family=ipv6 protocol=udp port=123 action=accept' \
	'/firewall/rule add name=web4-either from=left to=right family=ipv4 protocol=tcp port=8080 action=accept' \
	'/firewall/rule add name=not-smtp from=left to=right protocol=tcp port=!25 action=drop' \
	'/firewall/rule add name=ntp-own from=left to=right protocol=udp port=5300 src-port=1024-65535 action=accept' \
	'/firewall/rule add name=svc-port from=left to=right protocol=tcp port=8443 dst-service=http action=accept' \
	'/firewall/rule add name=off-ssh from=left to=right protocol=tcp port=22 disabled=yes action=accept' \
	'/commit message="rules with port" acknowledge=W-BAK-1' | session)
echo "$out" | tail -8 | cut -c1-240
check_has "the older image accepts port on rules and commits" "rc=0" "$out"
check_hasnt "and nothing was refused" "E-" "$out"
check "older: dns-either has port 53" 53 "$(rule dns-either port)"
check "older: not-smtp has the negated port" '!25' "$(rule not-smtp port)"
check "older: ntp-own has its own src-port" 1024-65535 "$(rule ntp-own src-port)"
check "older: off-ssh is disabled" yes "$(rule off-ssh disabled)"
OLDCHAIN=$(chain left.right)
echo "$OLDCHAIN" | head -40 | cut -c1-200 | sed 's/^/    older chain: /'
check_has "older, the kernel: the either-port rule is there (the old compile's own words)" "53" "$OLDCHAIN"

note "update to $GOOD (this build, schema 6), through the update flow"
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
box "cat >$STAGE/$FILE" <"$REL/$FILE"
printf '/system/update set reboot-delay=5s confirm=manual\n/commit message="update settings"\n' | session | grep -q "rc=0" && pass "settings committed" || fail "update settings"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_has "install is accepted" "rc=0" "$out"
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
expect_new_boot
wait_down 200 && pass "the box went down after the delay" || fail "the box did not reboot"
wait_ssh 400 && pass "back up" || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "running $GOOD" "$B" "$(root_now)"
wait_state on-trial 120 && pass "on trial, waiting for keep" || fail "state is $(state), not on-trial"

# stored <label> <reader>: every stored row as the design says, read through reader (rule: root over IPv4, rule6: the first user over IPv6)
stored() {
	_l=$1
	_r=$2
	check "$_l: dns-either is gone as one row (it is two)" "" "$($_r dns-either port 2>&1 | grep -a -v 'no row\|not found\|E-' )"
	check "$_l: dns-either-src has src-port 53" 53 "$($_r dns-either-src src-port)"
	check "$_l: dns-either-dst has dst-port 53" 53 "$($_r dns-either-dst dst-port)"
	check "$_l: dns-either-src has no dst-port (control: the sides are not mixed)" "" "$($_r dns-either-src dst-port)"
	check "$_l: dns-either-dst has no src-port" "" "$($_r dns-either-dst src-port)"
	check "$_l: dns-either-src stays enabled" no "$($_r dns-either-src disabled)"
	check "$_l: dns-either-dst stays enabled" no "$($_r dns-either-dst disabled)"
	check_has "$_l: dns-either-src comment says so" "Split on upgrade:" "$($_r dns-either-src comment)"
	check_has "$_l: dns-either-dst comment says so" "Split on upgrade:" "$($_r dns-either-dst comment)"
	check "$_l: ntp6-either-src is IPv6 still" ipv6 "$($_r ntp6-either-src family)"
	check "$_l: ntp6-either-dst is IPv6 still" ipv6 "$($_r ntp6-either-dst family)"
	check "$_l: ntp6-either-dst dst-port" 123 "$($_r ntp6-either-dst dst-port)"
	check "$_l: web4-either-src is IPv4 still" ipv4 "$($_r web4-either-src family)"
	check "$_l: web4-either-dst dst-port" 8080 "$($_r web4-either-dst dst-port)"
	check "$_l: not-smtp stays one row, name kept, negated src-port" '!25' "$($_r not-smtp src-port)"
	check "$_l: not-smtp negated dst-port" '!25' "$($_r not-smtp dst-port)"
	check "$_l: not-smtp stays enabled" no "$($_r not-smtp disabled)"
	check "$_l: no not-smtp-src (control: it was not split)" "" "$($_r not-smtp-src name | grep -a -v 'no row\|not found\|E-')"
	check "$_l: ntp-own is disabled, never widened" yes "$($_r ntp-own disabled)"
	check "$_l: ntp-own keeps its own src-port" 1024-65535 "$($_r ntp-own src-port)"
	check_has "$_l: ntp-own comment has the port 5300" "port=5300" "$($_r ntp-own comment)"
	check "$_l: svc-port is disabled" yes "$($_r svc-port disabled)"
	check_has "$_l: svc-port comment has the port 8443" "port=8443" "$($_r svc-port comment)"
	check "$_l: off-ssh-src is disabled (it was)" yes "$($_r off-ssh-src disabled)"
	check "$_l: off-ssh-dst is disabled" yes "$($_r off-ssh-dst disabled)"
	check "$_l: off-ssh-dst dst-port" 22 "$($_r off-ssh-dst dst-port)"
}
note "on trial: the stored rows, over IPv4 as root"
stored "on trial" rule
note "and over IPv6 as the first user"
stored "on trial, IPv6" rule6

note "the notice N-FW-2: a commit lists it for each row the migration made or disabled, and for no other row"
box 'flint /firewall/rule print 2>&1' | cut -c1-200 | head -20 | sed 's/^/    rules: /'
out=$(printf '%s\n' '/firewall/zone set where name=left comment=lab-left' '/commit message="a change that touches no rule" acknowledge='"$ACK" | session)
echo "$out" | grep -a "N-FW-2" | cut -c1-200 | head -3 | sed 's/^/    /'
# 7 stored rows: 3 split in two (6 rows), the negated one (1), the two disabled for their own port or service (2), the disabled one split in two (2) = 11
check "N-FW-2 names each of the 11 rows made or disabled" 11 "$(printf '%s\n' "$out" | grep -a -c 'notice N-FW-2')"
check "and none for the management rules (control: the pattern would see one)" 0 "$(printf '%s\n' "$out" | grep -a 'notice N-FW-2' | grep -a -c 'management')"
check_has "the commit went through" "rc=0" "$out"

note "the kernel's own rules"
NEW=$(chain left.right)
echo "$NEW" | cut -c1-200 | sed 's/^/    chain: /'
check "the kernel: a source-port rule for 53 (dns-either-src)" 1 "$(n "$NEW" 'udp sport 53')"
check "the kernel: a destination-port rule for 53 (dns-either-dst)" 1 "$(n "$NEW" 'udp dport 53')"
check "the kernel: the IPv6 source-port rule for 123" 1 "$(n "$NEW" 'udp sport 123')"
check "the kernel: the IPv6 destination-port rule for 123" 1 "$(n "$NEW" 'udp dport 123')"
check "the kernel: IPv4 source-port rule for 8080" 1 "$(n "$NEW" 'tcp sport 8080')"
check "the kernel: IPv4 destination-port rule for 8080" 1 "$(n "$NEW" 'tcp dport 8080')"
check "the kernel: nothing for the disabled row's ports (22, control)" 0 "$(n "$NEW" ' 22 ')"
check "the kernel: nothing for ntp-own's 5300 (disabled)" 0 "$(n "$NEW" '(sport|dport) 5300')"
check "the kernel: nothing for svc-port's 8443 (disabled)" 0 "$(n "$NEW" '(sport|dport) 8443')"

note "revert: the older boot environment reads its own schema-5 config, with port, untouched"
expect_new_boot
out=$(cli /system/update revert)
check_has "revert is accepted" "rc=0" "$out"
wait_down 200 || fail "no reboot for the revert"
wait_ssh 400 || { fail "no SSH after the revert"; results; }
wait_settled 120
check "back on $FROM" "$A" "$(root_now)"
check "reverted: dns-either is one row with port 53" 53 "$(rule dns-either port)"
check "reverted: no dns-either-src row (control: the migration is not applied to the older config)" "" "$(rule dns-either-src name | grep -a -v 'no row\|not found\|E-')"
check "reverted: not-smtp has its negated port" '!25' "$(rule not-smtp port)"
check "reverted: ntp-own is enabled again, as it was" no "$(rule ntp-own disabled)"

note "retry: the older config is migrated again, from where it was left"
out=$(cli /system/update retry)
check_has "retry is accepted" "rc=0" "$out"
wait_state armed 300 && pass "retry armed" || fail "retry did not arm: $(state)"
expect_new_boot
wait_down 200 || fail "no reboot for the retry"
wait_ssh 400 || { fail "no SSH after the retry"; results; }
wait_settled 120
check "running $GOOD again" "$B" "$(root_now)"
wait_state on-trial 120 && pass "on trial again" || fail "state is $(state), not on-trial"
stored "second trial" rule

note "keep, and the same after a reboot"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 200 ]; do
	case $(state) in idle*) break ;; esac
	sleep 5
done
check "idle after keep" idle "$(state)"
reboot_box "after keep"
wait_ssh 300 || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "still $GOOD" "$B" "$(root_now)"
stored "after keep and a reboot" rule
stored "after keep and a reboot, IPv6" rule6
AFTER=$(chain left.right)
check "after the reboot, the kernel: the source-port rule for 53" 1 "$(n "$AFTER" 'udp sport 53')"
check "after the reboot, the kernel: the destination-port rule for 53" 1 "$(n "$AFTER" 'udp dport 53')"
check "after the reboot, the kernel: the IPv6 rules for 123" 2 "$(n "$AFTER" 'meta nfproto ipv6 udp (s|d)port 123')"
check "after the reboot, the kernel: the IPv4 rules for 8080" 2 "$(n "$AFTER" 'meta nfproto ipv4 tcp (s|d)port 8080')"

note "traffic through the box: a host on the segment of the box's eth1 (left) and one on eth2's (right)"
# The runner holds a host on each segment. RIGHT_NIC is the runner's port on the box's eth2 segment (VLAN 2134 on this lab).
# Forwarding is off by default, so it is turned on after the update is kept (while the update is on trial, its health check
# watches that setting and would revert the box).
RIGHT_NIC=${RIGHT_NIC:-eth5}
nsx() { _n=$1; shift; ip netns exec "$_n" "$@"; }
mkns() { # ns bridge a4 gw4 a6 gw6
	ip netns add "$1"; ip link add "v$1" type veth peer name "h$1"; ip link set "v$1" master "$2" up
	ip link set "h$1" netns "$1" name eth0; nsx "$1" ip link set lo up; nsx "$1" ip link set eth0 up
	nsx "$1" ip addr add "$3/24" dev eth0; nsx "$1" ip route add default via "$4"
	nsx "$1" ip -6 addr add "$5/64" dev eth0 nodad; nsx "$1" ip -6 route add default via "$6"
}
lab_ns_down() {
	for _n in fwt-l fwt-r; do ip netns del "$_n" 2>/dev/null; ip link del "v$_n" 2>/dev/null; done
	ip link del vmbr905 2>/dev/null
}
lab_ns_down
ip link add vmbr905 type bridge && ip link set "$RIGHT_NIC" master vmbr905 && ip link set "$RIGHT_NIC" up && ip link set vmbr905 up
mkns fwt-l vmbr902 10.93.0.20 10.93.0.11 2001:db8:93::20 2001:db8:93::11
mkns fwt-r vmbr905 10.94.0.20 10.94.0.11 2001:db8:94::20 2001:db8:94::11
out=$(printf '%s\n' \
	'add /ip/address address=10.93.0.11/24 interface=eth1' 'add /ip/address address=10.94.0.11/24 interface=eth2' \
	'add /ipv6/address address=2001:db8:93::11/64 interface=eth1' 'add /ipv6/address address=2001:db8:94::11/64 interface=eth2' \
	'add /interface/ethernet default-name=eth1' 'add /interface/ethernet default-name=eth2' \
	'set /ip/settings forward=yes' 'set /ipv6/settings forward=yes' 'commit message="the lab ports and forwarding" acknowledge=W-BAK-1' | session)
check_has "the lab ports and forwarding are committed" "rc=0" "$out"
check "the box forwards IPv4" 1 "$(box 'sysctl -n net.ipv4.ip_forward')"
check "the box forwards IPv6" 1 "$(box 'sysctl -n net.ipv6.conf.all.forwarding')"
sleep 2
cat >"$WORK/l3traffic.py" <<'PYEOF'
import socket, subprocess, sys
proto, fam, sport, dport = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
L = {'4': '10.93.0.20', '6': '2001:db8:93::20'}
R = {'4': '10.94.0.20', '6': '2001:db8:94::20'}
af = socket.AF_INET if fam == '4' else socket.AF_INET6
st = socket.SOCK_DGRAM if proto == 'udp' else socket.SOCK_STREAM
recv = f"""
import socket
s=socket.socket({af},{st}); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('{R[fam]}',{dport})); s.settimeout(3)
try:
    if {st}==socket.SOCK_STREAM:
        s.listen(1); c,a=s.accept(); d=c.recv(10); print('got',a[1])
    else:
        d,a=s.recvfrom(10); print('got',a[1])
except Exception: print('none')
"""
send = f"""
import socket,time
time.sleep(0.7)
s=socket.socket({af},{st}); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
s.bind(('{L[fam]}',{sport})); s.settimeout(2)
try:
    s.connect(('{R[fam]}',{dport}))
    s.send(b'hello')
except Exception: pass
time.sleep(1.5)
"""
p = subprocess.Popen(['ip', 'netns', 'exec', 'fwt-r', 'python3', '-c', recv], stdout=subprocess.PIPE, text=True)
subprocess.run(['ip', 'netns', 'exec', 'fwt-l', 'python3', '-c', send])
print(p.communicate()[0].strip())
PYEOF
# send <proto> <family 4|6> <source port> <destination port>: "got <the source port the receiver saw>" or "none"
send() { python3 "$WORK/l3traffic.py" "$@"; }
for f in 4 6; do
	check "IPv$f: the source-port rule (udp from port 53 to 9000, dns-either-src)" "got 53" "$(send udp $f 53 9000)"
	check "IPv$f: the destination-port rule (udp from 4000 to port 53, dns-either-dst)" "got 4000" "$(send udp $f 4000 53)"
	check "IPv$f: deny control: another pair of ports is dropped" none "$(send udp $f 4000 9000)"
	check "IPv$f: ntp-own (disabled for its own src-port) is not widened: port 5300 with a source port in its range is dropped" none "$(send udp $f 5000 5300)"
done
check "IPv6: the IPv6-only rule (ntp6-either-src, udp from 123)" "got 123" "$(send udp 6 123 9000)"
check "IPv4: deny control: the same ports on IPv4 are dropped (the rule is IPv6 only)" none "$(send udp 4 123 9000)"
check "IPv4: the IPv4-only rule (web4-either-src, tcp from 8080)" "got 8080" "$(send tcp 4 8080 9001)"
check "IPv4: the IPv4-only rule's destination side (web4-either-dst, tcp to 8080)" "got 4000" "$(send tcp 4 4000 8080)"
check "IPv6: deny control: the same ports on IPv6 are dropped (the rule is IPv4 only)" none "$(send tcp 6 8080 9001)"
check "IPv6: and its destination side" none "$(send tcp 6 4000 8080)"
lab_ns_down

note "port is refused now, with the way to write it"
out=$(printf '%s\n' '/firewall/rule add name=again from=left to=right protocol=udp port=53 action=accept' | session)
echo "$out" | head -5 | cut -c1-300
check_hasnt "port is not accepted on a new rule" "rc=0" "$out"
check_has "and the refusal names the field" "port" "$out"
out=$(printf '%s\n' '/firewall/rule add name=again from=left to=right protocol=udp dst-port=53 action=accept' '/discard' | session)
check_has "control: dst-port is taken" "rc=0" "$out"

results

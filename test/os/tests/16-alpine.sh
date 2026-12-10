#!/bin/sh
# T-UPD-2, M10's exit crossing (A-348): a box installed from an image built on Alpine v3.23 updates
# to one built on v3.24 from the same Flintwall commit, with the management port and a denied port
# probed from outside before and after, on IPv4, and on IPv6 when BOX6 names the box's IPv6 address
# on a bridge that carries it. Then it falls back to the v3.23 version, which runs on its own config,
# and repeats the update.
#
# Needs the v3.23 image as the ISO prepare fetched (VERSION=$FROM), and $WORK/releases/flintwall-$GOOD-x86_64.fwi
# built on v3.24, with lab.pub, as m10-test-request.md says.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
serial_start
FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
REL=$WORK/releases
STAGE=/var/lib/flintwall/staging
A=zroot/ROOT/fw-$FROM
B=zroot/ROOT/fw-$GOOD
[ -s "$REL/flintwall-$GOOD-x86_64.fwi" ] || { fail "no $REL/flintwall-$GOOD-x86_64.fwi"; results; }

note "a fresh install from the v3.23 image"
PASS_HASH=$(test_password_hash)
export PASS_HASH
if [ -n "${BOX6:-}" ]; then
	# This side's address on the box's network, HOST6, made here if the bridge hasn't one, and gone at
	# the end of a run that gets there: the host's bridge has only link-local IPv6 as the lab sets it up.
	HOST6=${HOST6:-2001:db8:90::1}
	# Not by a trap, as lib.sh's lock has the EXIT trap: test 13 takes the same address away at its end.
	ip -6 addr show dev vmbr90 | grep -q "inet6 $HOST6/" || ip -6 addr add "$HOST6/64" dev vmbr90 nodad
	install_and_boot "mgmt-ipv6=$BOX6/64" || results
else
	install_and_boot || results
fi
check "with this build's fw-update, not an older image's" "$(cat "$REL/fw-update.sha256" 2>/dev/null)" "$(box 'sha256sum /usr/sbin/fw-update | cut -d" " -f1')"
fwu() { box "/usr/sbin/fw-update $*"; }
# The branch the running image was built from, as its build recorded it: the image ships no
# /etc/alpine-release. musl's own version, read from its loader below, is the independent check.
alpine_now() { box "sed -n 's/^alpine=//p' /usr/share/flintwall/manifest"; }
expect_root() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		[ "$(root_now 2>/dev/null)" = "$1" ] && return 0
		sleep 3
	done
	return 1
}
wait_committed() {
	_t=$(date +%s)
	while [ "$(box "zfs get -H -o value org.flintwall:trial $1")" = pending ] && [ $(($(date +%s) - _t)) -lt 400 ]; do sleep 5; done
	box "zfs get -H -o value org.flintwall:trial $1"
}
# The policy from outside, by hand rather than from the build: SSH answers on the management port,
# and a second sshd on 2323, listening on both families, doesn't, each deny with its control on the
# same path. BusyBox's nc listens on IPv4 only, so it can't be the listener (test 06).
banner_of() { timeout 3 bash -c "exec 3<>/dev/tcp/$1/${2:-22} && head -c 7 <&3" 2>/dev/null; }
listen() {
	box 'kill $(cat /run/test-sshd.pid 2>/dev/null) 2>/dev/null; /usr/sbin/sshd.pam -p 2323 -o PidFile=/run/test-sshd.pid'
	check "$1: the listener on 2323 is really there, both families" 2 "$(box 'ss -H -ltn | grep -c :2323')"
}
probe() {
	label=$1
	check "$label: IPv4, management answers" SSH-2.0 "$(banner_of "$BOX" 22)"
	check "$label: IPv4, 2323 is shut" "" "$(banner_of "$BOX" 2323)"
	if [ -n "${BOX6:-}" ]; then
		check "$label: IPv6, management answers" SSH-2.0 "$(banner_of "$BOX6" 22)"
		check "$label: IPv6, 2323 is shut" "" "$(banner_of "$BOX6" 2323)"
	else
		gap "$label: IPv6 not probed: set BOX6 to the box's IPv6 address on a bridge that carries it"
	fi
}

before_alpine=$(alpine_now)
before_musl=$(box '/usr/lib/libc.musl-x86_64.so.1 2>&1 | sed -n "s/^Version //p"')
check_has "installed from v3.23" "v3.23" "$before_alpine"
check_has "the image's manifest says so" "alpine=v3.23" "$(box cat /usr/share/flintwall/manifest)"
listen "before, on v3.23"
probe "before, on v3.23"

note "the update to $GOOD, built on v3.24"
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null
box "cat >$STAGE/flintwall-$GOOD-x86_64.fwi" <"$REL/flintwall-$GOOD-x86_64.fwi"
out=$(fwu install "$STAGE/flintwall-$GOOD-x86_64.fwi" -no-reboot -ack no-watchdog 2>&1) || fail "install: $out"
reboot_box "to v3.24"
expect_root "$B" 150 && pass "on $GOOD's trial" || fail "not on $GOOD: $(root_now)"
wait_ssh 60 >/dev/null
check "committed" committed "$(wait_committed "$B")"
after_alpine=$(alpine_now)
after_musl=$(box '/usr/lib/libc.musl-x86_64.so.1 2>&1 | sed -n "s/^Version //p"')
check_has "now on v3.24" "v3.24" "$after_alpine"
[ "$before_musl" != "$after_musl" ] && pass "musl moved, $before_musl to $after_musl" || fail "musl didn't move: $before_musl and $after_musl"
note "the kernel and ZFS on each: $(box 'uname -r; cat /sys/module/zfs/version')"
listen "after, on v3.24"
probe "after, on v3.24"
check "the core runs the config cloned from v3.23's" "zroot/data/config-fw-$GOOD" "$(box "awk '\$2 == \"/config\" { print \$1 }' /proc/mounts")"

note "fall back: v3.23 again, through a trial, on its own config"
# The test images and the test releases carry no security floor (A-810), so going back is an ordinary
# downgrade. A floor here would refuse it, as round 1 of updatefix found when the release had one.
check "no security floor after the update" "" "$(box "cat /var/lib/flintwall/update/security-floor 2>/dev/null")"
box "/usr/sbin/fw-update be activate fw-$FROM" >/dev/null 2>&1 &
wait_down 150 >/dev/null
expect_root "$A" 200 && pass "back on $FROM" || fail "not on $FROM: $(root_now)"
wait_ssh 60 >/dev/null
check "committed again" committed "$(wait_committed "$A")"
check_has "on v3.23 again" "v3.23" "$(alpine_now)"
check "on its own config" "zroot/data/config-fw-$FROM" "$(box "awk '\$2 == \"/config\" { print \$1 }' /proc/mounts")"
listen "fallen back, on v3.23"
probe "fallen back, on v3.23"
gap "activating an older version doesn't yet list the newer version's commits it lacks (A-343), or flag removed users (A-347)"

note "and the update again"
out=$(fwu install "$STAGE/flintwall-$GOOD-x86_64.fwi" -no-reboot -ack no-watchdog 2>&1) || fail "install again: $out"
be=$(fwu status | sed -n 's/.*"be": "\(fw-[^"]*\)".*/\1/p' | head -1)
check "a second boot environment of the same version gets its own name" "fw-$GOOD-2" "$be"
reboot_box "to v3.24 again"
expect_root "zroot/ROOT/$be" 150 && pass "on $be's trial" || fail "not on $be: $(root_now)"
wait_ssh 60 >/dev/null
check "committed" committed "$(wait_committed "zroot/ROOT/$be")"
listen "updated again"
probe "updated again"
[ -z "${BOX6:-}" ] || ip -6 addr del "$HOST6/64" dev vmbr90 2>/dev/null
results

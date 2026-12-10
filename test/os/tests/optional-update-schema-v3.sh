#!/bin/sh
# An update across the schema-3 renames (the words of version 2 become the words of version 3): the box is
# installed from an image built BEFORE the renames (the build of the commit before they merged, version 1.0.0),
# given a config in the old words, and updated to this build's release (GOOD, built from the commit under test).
# After the update (kept) the config must read in the new words, with the nine inverted singletons (enabled to
# disabled) right in both senses, the kernel's own values unchanged, and the old names not served.
#
# Needs: a prepare of the OLD image as FROM (run-all.sh from a worktree of the older commit, build then prepare),
# then the new commit's releases (the updates stage) in $WORK/releases: lab.pub and flintwall-$GOOD-x86_64.fwi.
# Not in the default list of tests (its name has no number, as it needs an older image): TESTS=optional-update-schema-v3. The read of the
# new words is over IPv4 as root and over IPv6 as the first user.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
serial_start
FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
BOX6=${BOX6:-2001:db8:90::11}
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
get() { box "flint get $1 2>&1"; }
# field <path> <name>: the value of one field, as the core prints it ("" when the field is not there)
field() { get "$1" | sed -n "s/^ *\"$2\": *\"\{0,1\}\([^\",]*\)\"\{0,1\},\{0,1\}\$/\1/p" | head -1 | tr -d '\r'; }
first6() { ADMIN_ADDR=$BOX6 admin "$@" 2>&1; }

note "the config in the older words, on the older image"
# Old words: enabled (the nine singletons), tcp-timestamps disabled, sysrq off. The older core takes them as set.
out=$(printf '/ip/dns set enabled=no\n/system/ntp/client set enabled=no\n/ip/settings set tcp-timestamps=disabled\n/system/console set sysrq=off\n/commit message="older words" acknowledge=W-FW-01\n' | session)
echo "$out" | tail -4 | cut -c1-200
check_has "the older words are accepted and applied" "rc=0" "$out"
DNS_OLD=$(field /ip/dns enabled)
NTP_OLD=$(field /system/ntp/client enabled)
TS_OLD=$(field /ip/settings tcp-timestamps)
SYSRQ_OLD=$(field /system/console sysrq)
check "older words: /ip/dns enabled is stored as no" false "$DNS_OLD"
check "older words: /system/ntp/client enabled is stored as no" false "$NTP_OLD"
check "older words: tcp-timestamps is disabled" disabled "$TS_OLD"
check "older words: sysrq is off" off "$SYSRQ_OLD"
check "the kernel has tcp timestamps off" 0 "$(box 'cat /proc/sys/net/ipv4/tcp_timestamps')"
check "and sysrq off" 0 "$(box 'cat /proc/sys/kernel/sysrq')"
REV_OLD=$(box 'flint history 1 2>&1' | sed -n 's/^ *"rev": *\([0-9]*\).*/\1/p' | head -1)
echo "the commit this box is at: $REV_OLD"

note "update to $GOOD (this build, schema 3)"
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

note "on trial: the config comes up in the new words"
check "the core runs and answers" 1 "$(get /system/identity | grep -a -c '"name"')"
check "/ip/dns: the old name enabled is not served" "" "$(field /ip/dns enabled)"
check "/ip/dns: disabled is yes, as enabled was no" true "$(field /ip/dns disabled)"
check "/system/ntp/client: the old name is not served" "" "$(field /system/ntp/client enabled)"
check "/system/ntp/client: disabled is yes" true "$(field /system/ntp/client disabled)"
check "tcp-timestamps: disabled became no" no "$(field /ip/settings tcp-timestamps)"
check "sysrq: off became no" no "$(field /system/console sysrq)"
check "the kernel still has tcp timestamps off" 0 "$(box 'cat /proc/sys/net/ipv4/tcp_timestamps')"
check "and sysrq off" 0 "$(box 'cat /proc/sys/kernel/sysrq')"
check_hasnt "control: the old word is refused now" "rc=0" "$(cli /ip/settings set tcp-timestamps=disabled)"
check_has "control: the new word is taken" "rc=0" "$(cli /ip/settings set tcp-timestamps=no)"
check "no alarm about the config" 0 "$(box 'flint get /system/health 2>&1' | grep -a -c -i 'migrat')"
# The first user's print marks a disabled singleton with an X flag (the row's own words, in the new schema).
check_has "over IPv6, as the first user: /ip/dns print marks the singleton disabled (X)" "0 X" "$(first6 '/ip/dns print')"
check_hasnt "control: /system/service/ssh, which was not turned off, has no X" "0 X" "$(first6 '/system/service/ssh print')"

note "keep, and the same after a reboot"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
wait_state idle 120 && pass "idle after keep" || fail "state is $(state)"
reboot_box "after keep"
wait_ssh 300 || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "still $GOOD" "$B" "$(root_now)"
check "after the reboot: /ip/dns disabled" true "$(field /ip/dns disabled)"
check "/system/ntp/client disabled" true "$(field /system/ntp/client disabled)"
check "sysrq in the new words" no "$(field /system/console sysrq)"
results

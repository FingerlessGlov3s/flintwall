#!/bin/sh
# T-UPD-10: the update flow's install (step 2), driven through the core as root's CLI (flint) and, for reads,
# through the first user's CLI on the box's IPv6 address as well: a real install from $FROM to $GOOD
# into a new boot environment, the commit hold and the reboot-delay countdown with a cancel in it, the
# reboot into the trial, W-UPDATE-TRIAL and E-REBOOT-2 on trial, a revert, a retry of the version that
# was reverted, and keep. A refused file is the control for the accepted one, and a check that fails
# must exit non-zero where a check that passes exits 0.
#
# Needs the same releases test 15 does (run-all.sh's updates stage): $WORK/releases/lab.pub and
# flintwall-$GOOD-x86_64.fwi, signed with the lab key, built from this commit.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 24
FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
BOX6=${BOX6:-2001:db8:90::11}
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM: run prepare with VERSION=$FROM"; results; }
REL=$WORK/releases
[ -s "$REL/lab.pub" ] && [ -s "$REL/flintwall-$GOOD-x86_64.fwi" ] || { fail "no $REL/lab.pub and flintwall-$GOOD-x86_64.fwi: run the updates stage"; results; }

note "a fresh install of $FROM, with an IPv6 management address"
# Tests 13 and 16 take the runner's IPv6 address off the bridge at their end: put it back, or every IPv6 read says "Network unreachable".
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
fwu() { box "/usr/sbin/fw-update $*"; }
# flint runs a line as root's CLI, with its exit status last.
cli() { box "flint $* 2>&1; echo rc=\$?"; }
# fl runs lines on stdin as one session, so a commit follows its set.
session() { box 'flint 2>&1; echo rc=$?'; }
state() { box 'flint status /system/update 2>&1' | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
status() { box 'flint status /system/update 2>&1'; }
# status6 reads the same through the first user's CLI over IPv6.
status6() { ADMIN_ADDR=$BOX6 admin '/system/update status' 2>&1; }
history() { box 'flint /system/update/history print 2>&1'; }
wait_state() { # <state prefix> <seconds>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		case $(state) in "$1"*) return 0 ;; esac
		sleep 3
	done
	return 1
}
put() { box "cat >$STAGE/$1" <"$REL/$1"; }

box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
put "$FILE"
# One byte changed near the end of the payload.
box "cp $STAGE/$FILE $STAGE/tampered-$GOOD.fwi && printf 'X' | dd of=$STAGE/tampered-$GOOD.fwi bs=1 seek=\$((\$(stat -c %s $STAGE/$FILE) - 3000)) conv=notrunc 2>/dev/null"
# A reboot-delay long enough to act in, and a trial that waits for keep.
printf '/system/update set reboot-delay=45s confirm=manual\n/commit message="test 19: update settings"\n' | session | grep -q "rc=0" && pass "settings committed" || fail "settings"
check_has "state is idle to start" "idle" "$(state)"

note "a failed action exits non-zero, a passing one exits 0"
out=$(cli /system/update install file=tampered-$GOOD.fwi ack=no-watchdog)
check_has "the tampered file is accepted to try (the work is in the background)" "rc=0" "$out"
wait_state failed 120 && pass "the tampered file fails" || fail "the tampered file did not fail: $(state)"
check_has "its reason has the code" "E-UPDATE" "$(state)"
check_has "the failure is in the history" "failed" "$(history)"
check_has "the history row has the file as its source" "tampered-$GOOD.fwi" "$(history)"
check "nothing was prepared" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
out=$(cli /system/update install file=nothing-$GOOD.fwi)
check_hasnt "a file that is not staged exits non-zero" "rc=0" "$out"
out=$(cli /system/update check)
check_hasnt "a check with nothing to fetch from exits non-zero" "rc=0" "$out"
out=$(cli /system/update verify file=$FILE)
check_has "control: verify of the good file exits 0" "rc=0" "$out"

note "check=yes: everything but the arming, then discarded"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_has "the good file is accepted for a check" "rc=0" "$out"
wait_state idle 300 && pass "the check ends idle" || fail "the check did not end: $(state)"
check_has "its report is in status" "passed" "$(status)"
check_has "its report is in status over IPv6 too" "passed" "$(status6)"
check "nothing was prepared" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"

note "the countdown, the hold, and a cancel in it"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_has "install is accepted" "rc=0" "$out"
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
check_has "the new boot environment is there" "$B" "$(box 'zfs list -H -o name')"
check_has "reboot-at is in status" '"reboot-at": "20' "$(status)"
out=$(printf '/system/identity set name=held\n/commit message="in the hold"\n' | session)
check_has "a commit in the hold is refused, with the reason" "waiting for its reboot" "$out"
check_hasnt "and not applied" "applied" "$out"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_has "a second install is busy and names the state" "E-UPDATE-BUSY" "$out"
out=$(cli /system/update cancel)
check_has "cancel in the countdown" "rc=0" "$out"
check_has "back to idle" "idle" "$(state)"
check "the boot environment is gone" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
check "BootNext is clear" "" "$(box "efibootmgr | sed -n 's/^BootNext: //p'")"
sleep 50
check "still on $FROM after the delay would have passed" "$A" "$(root_now)"
out=$(printf '/system/identity set name=notheld\n/commit message="after the cancel"\n' | session)
check_hasnt "control: a commit after the cancel is not held" "E-UPDATE-BUSY" "$out"
check_has "the cancel is in the history" "cancelled" "$(history)"

note "the install, the reboot, the trial"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 || fail "not armed: $(state)"
expect_new_boot
wait_down 200 && pass "the box went down after the delay" || fail "the box did not reboot"
wait_ssh 400 && pass "back up" || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "running $GOOD" "$B" "$(root_now)"
wait_state on-trial 120 && pass "on trial, waiting for keep" || fail "state is $(state), not on-trial"
check_has "the same over IPv6" "on-trial" "$(status6)"
out=$(printf '/system/identity set name=ontrial\n/commit message="on trial"\n' | session)
check_has "a commit on trial warns W-UPDATE-TRIAL" "W-UPDATE-TRIAL" "$out"
out=$(cli /system/reboot reboot)
check_has "a reboot on trial is refused, with the reason" "a reboot now reverts it" "$out"
check "and nothing rebooted" "$B" "$(root_now)"
out=$(printf '/system/identity set name=ontrial\n/commit message="on trial" acknowledge=W-UPDATE-TRIAL\n' | session)
check_has "the acknowledged commit is applied" "applied" "$out"
out=$(cli /system/update install file=$FILE)
check_has "an install on trial is busy" "E-UPDATE-BUSY" "$out"

note "revert, then retry the version that was reverted"
expect_new_boot
out=$(cli /system/update revert)
check_has "revert is accepted" "rc=0" "$out"
wait_down 200 || fail "no reboot for the revert"
wait_ssh 400 || { fail "no SSH after the revert"; results; }
wait_settled 120
check "back on $FROM" "$A" "$(root_now)"
check_has "the history has the revert" "reverted" "$(history)"
check_has "the version is marked failed" "failed" "$(fwu be list)"
out=$(cli /system/update retry)
check_has "retry is accepted" "rc=0" "$out"
wait_state armed 300 && pass "retry armed" || fail "retry did not arm: $(state)"
expect_new_boot
wait_down 200 || fail "no reboot for the retry"
wait_ssh 400 || { fail "no SSH after the retry"; results; }
wait_settled 120
check "running $GOOD again" "$B" "$(root_now)"
wait_state on-trial 120 || fail "state is $(state)"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
wait_state idle 200 && pass "the trial ended" || fail "the trial did not end: $(state)"
check_has "and it committed" "committed" "$(history)"
check "$GOOD is the default" "$B" "$(box "zpool get -H -o value bootfs zroot")"
check_has "the history has the retry" "retry" "$(history)"
check_has "and its source" "$FILE" "$(history)"
out=$(cli /system/update keep)
check_has "keep with no trial is refused" "E-UPDATE-STATE" "$out"
out=$(printf '/system/identity set name=final\n/commit message="after keep"\n' | session)
check_hasnt "control: a commit after keep carries no trial warning" "W-UPDATE-TRIAL" "$out"
check_has "the history over IPv6 agrees" "committed" "$(ADMIN_ADDR=$BOX6 admin '/system/update/history print' 2>&1)"

results

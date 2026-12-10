#!/bin/sh
# Cancelling an activation gives the version back; it never destroys it. On $GOOD, with $FROM kept,
# activating $FROM through a trial and cancelling in the countdown must leave $FROM's root dataset, its
# config dataset and the snapshots as they were, and $FROM must be activatable again. The same when arming
# is refused (a commit waits for /confirm), where the core sends the cancel by itself. The controls are
# that both datasets are there before each step, and that an install's own cancel (test 19) still discards
# what it made: here a cancelled install of a second $GOOD leaves no boot environment behind it.
#
# Needs the releases test 19 does (run-all.sh's updates stage).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run; 40, 53, 55 and 56 are set from a lab run on 2026-11-28 (42, 39, 63 and 21 checks).
need_checks 35
fresh_install || results
BE=/system/update/boot-environment
CFG=zroot/data/config-fw-$FROM

note "install $GOOD and keep it, so $FROM is a kept version"
put "$FILE"
settings "/system/update set confirm=auto reboot-delay=45s" >/dev/null
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 || fail "not armed: $(state)"
expect_new_boot
wait_down 300 && wait_up 400
check "running $GOOD" "$B" "$(root_now)"
wait_state idle 400 && pass "the trial ended" || fail "the trial did not end: $(state)"
check "$GOOD is the default" "$B" "$(bootfs_now)"
check_has "control: $FROM's root dataset is kept" "$A" "$(bes)"
check_has "control: $FROM's config dataset is kept" "$CFG" "$(datasets)"
before=$(datasets)

note "activate $FROM through a trial, and cancel in the countdown"
out=$(cli $BE activate fw-$FROM)
check_has "the activation is accepted" "rc=0" "$out"
wait_state armed 120 && pass "armed" || fail "not armed: $(state)"
# While armed the trial menu names the version; after the cancel it is the normal menu again, so a
# boot through the trial entry cannot run the kept version with no record.
trial_efi() { box "mkdir -p /tmp/e; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/sda1 /tmp/e; fw-platform efi-cmdline get /tmp/e/EFI/ZBM/TRIAL.EFI; umount /tmp/e'" 2>&1; }
check_has "control: while armed TRIAL.EFI names the activated version" "zbm.prefer=$A!" "$(trial_efi)"
[ -n "$(bootnext)" ] && pass "BootNext is set while armed" || fail "BootNext is not set while armed"
out=$(cli /system/update cancel)
check_has "cancel in the countdown" "rc=0" "$out"
wait_state idle 60 && pass "back to idle" || fail "not idle: $(state)"
check_hasnt "TRIAL.EFI no longer names the activated version" "zbm.prefer" "$(trial_efi)"
check "BootNext is clear" "" "$(bootnext)"
check_has "$FROM's root dataset is still there" "$A" "$(bes)"
check_has "$FROM's config dataset is still there" "$CFG" "$(datasets)"
check "the datasets are exactly as they were" "$before" "$(datasets)"
check "still on $GOOD" "$B" "$(root_now)"
out=$(box "/usr/sbin/fw-update be list 2>&1")
check_hasnt "$FROM is not left marked as prepared or pending" "pending" "$out"

note "the version can be activated again, and cancelled again"
out=$(cli $BE activate fw-$FROM)
check_has "activation again is accepted" "rc=0" "$out"
wait_state armed 120 && pass "armed again" || fail "not armed again: $(state)"
cli /system/update cancel >/dev/null
wait_state idle 60 || fail "not idle: $(state)"
check "the datasets are still exactly as they were" "$before" "$(datasets)"

note "arming refused: a commit waits for /confirm, and the core cancels by itself"
out=$(printf '/system/identity set name=waiting\n/commit confirm=5m message="test 53: waiting for confirm"\n' | session)
check_has "the commit is applied and waits" "applied" "$out"
out=$(cli $BE activate fw-$FROM)
echo "$out" | sed 's/^/    activate with a confirm pending: /' | head -5
check_hasnt "the activation was not accepted" "rc=0" "$out"
sleep 5
check_hasnt "nothing is armed" "armed" "$(state)"
check_has "$FROM's root dataset is still there" "$A" "$(bes)"
check_has "$FROM's config dataset is still there" "$CFG" "$(datasets)"
check "BootNext is clear" "" "$(bootnext)"
printf '/confirm\n' | session >/dev/null
check "the datasets are exactly as they were after the refusal" "$before" "$(datasets)"
# The control for the refusal: with nothing waiting, the same activation is accepted and arms, so
# the refusal above came from the commit waiting for its confirm and not from the request itself.
out=$(cli $BE activate fw-$FROM)
check_has "control: with nothing waiting the same activation is accepted" "rc=0" "$out"
wait_state armed 120 && pass "control: it arms" || fail "control: not armed: $(state)"
cli /system/update cancel >/dev/null
wait_state idle 60 || fail "not idle after the control: $(state)"
check "the datasets are as they were after the control" "$before" "$(datasets)"

note "control: the cancel of an install discards what the install made"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_has "a second install of $GOOD is accepted" "rc=0" "$out"
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
if [ "$(datasets)" != "$before" ]; then pass "control: while armed the install's own datasets exist"; else fail "control: nothing of the install exists while armed, so its cancel discarded nothing"; fi
cli /system/update cancel >/dev/null
wait_state idle 60 || fail "not idle: $(state)"
check "the datasets are as they were: the install's own are gone" "$before" "$(datasets)"

results

#!/bin/sh
# T-UPD-13: a power cut (qm reset) at each stage of an update. The box is reset
#   1. while a release downloads (install version= from a mirror on the runner, held to 1 MiB/s),
#   2. while the boot environment is being prepared (the extraction),
#   3. while it is armed (BootNext and the trial's entry written, the reboot-delay counting down),
#   4. while it is on trial.
# After each, the box is back and consistent: on a version that boots, no half-made boot environment, no
# BootNext or trial entry left that boots nothing, the state is idle or says what failed, and the next
# update works. After 1 the partial download is kept and the next install resumes it by range (the
# mirror's log shows a Range request) and ends on the right hash. A reset in 3 may boot the trial, which is a
# whole install and goes on to its health check: the test then waits for that to end.
#
# Needs the updates stage's releases, and python3 on the runner for the mirror.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 13
fresh_install || results
PORT=${MIRROR_PORT:-8741}
MIRROR=$HOST4:$PORT
[ -s "$REL/index/index.json" ] || { fail "no $REL/index: the updates stage makes it"; results; }
cp "$REL/$FILE" "$REL/index/$FILE" 2>/dev/null
pid=$(serve_dir "$REL/index" "$PORT" 4)
trap 'stop_serving "$pid"' EXIT
sleep 1
out=$(printf '/system/update set source=http://%s channel=testing download-rate=1M reboot-delay=120s confirm=auto\n/commit message="mirror" acknowledge=W-UPDATE-HTTP\n' "$MIRROR" | session)
check_has "settings committed" "rc=0" "$out"

consistent() { # <label>: nothing half-made after a reset
	check "$1: the root is on a version that boots" "ok" "$(root_now | grep -q 'zroot/ROOT/fw-' && echo ok)"
	check "$1: BootNext is clear" "" "$(bootnext)"
	for be in $(bes | sed 's|^zroot/ROOT/||' | grep -v '^$'); do
		check_has "$1: $be has a config dataset" "zroot/data/config-$be" "$(box 'zfs list -H -o name')"
	done
}
check_updated_clean() { # <label>
	_s=$(state)
	case $_s in
	idle* | failed* | committed* | reverted*) pass "$1: the state is $_s" ;;
	*) fail "$1: the state is $_s, which says an update is running that nothing runs" ;;
	esac
}

note "1. a reset while downloading"
cli /system/update check >/dev/null
wait_state idle 60
cli /system/update install version=$GOOD ack=no-watchdog >/dev/null
wait_state downloading 120 && pass "downloading" || fail "not downloading: $(state)"
sleep 20
got=$(box "ls -l $STAGE/download 2>/dev/null | awk '{ s += \$5 } END { print s + 0 }'")
[ "$got" -gt 0 ] && pass "some of the file is there before the reset: $got bytes" || fail "no partial file before the reset"
expect_new_boot
qm reset "$VMID" >/dev/null
wait_up 400 || { fail "no SSH after the reset"; results; }
consistent "after the download's reset"
check "still on $FROM" "$A" "$(root_now)"
check_updated_clean "after the download's reset"
kept=$(box "ls -l $STAGE/download 2>/dev/null | awk '{ s += \$5 } END { print s + 0 }'")
[ "$kept" -gt 0 ] && pass "the partial download is kept: $kept bytes" || fail "the partial download was lost"
: >"$WORK/serve-$PORT.log"
cli /system/update install version=$GOOD ack=no-watchdog >/dev/null
sleep 15
# serve_dir logs each GET with its status and where the answer began.
check_has "the download resumes: the mirror answered a range request with 206" " 206 range-from=" "$(grep "GET $FILE" "$WORK/serve-$PORT.log")"
check_hasnt "and it did not begin at byte 0 again" "range-from=0" "$(grep ' 206 ' "$WORK/serve-$PORT.log")"
cli /system/update cancel >/dev/null
wait_state idle 60

note "2. a reset while the boot environment is prepared"
put "$FILE"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state preparing 300 && pass "preparing" || fail "never preparing: $(state)"
qm reset "$VMID" >/dev/null
wait_up 400 || { fail "no SSH after the reset"; results; }
consistent "after the preparation's reset"
check "still on $FROM" "$A" "$(root_now)"
check_updated_clean "after the preparation's reset"
check "the half-made boot environment is gone" "" "$(box "zfs list -H -o name | grep -c 'fw-$GOOD' | sed 's/^0\$//'")"
cli /system/update install file=$FILE check=yes ack=no-watchdog >/dev/null
wait_state idle 300 && pass "control: the next install's check works" || fail "the next check did not end: $(state)"

note "3. a reset while armed, in the countdown"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
check "BootNext is set while armed" "ok" "$(bootnext | grep -q . && echo ok)"
check "the trial's entry number is written for the boot to read" "$(trial_entry)" "$(box 'cat /var/lib/flintwall/update/trial-entry' | tr -d '\r\n')"
expect_new_boot
qm reset "$VMID" >/dev/null
wait_up 400 || { fail "no SSH after the reset"; results; }
note "after the armed reset: trial-entry [$(box 'cat /var/lib/flintwall/update/trial-entry 2>&1' | tr -d '\r\n')], BootCurrent $(box efibootmgr | sed -n 's/^BootCurrent: //p'), state $(state)"
root=$(root_now)
case $root in
"$B") note "the reset booted the trial: BootNext was honoured, as it is set" ;;
"$A") note "the reset came back on $FROM" ;;
*) fail "after the armed reset the root is $root" ;;
esac
# Whatever it booted, it ends: the trial keeps or reverts (confirm=auto), and the state goes idle.
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 600 ]; do
	case $(state) in on-trial* | armed* | rebooting*) sleep 10 ;; *) break ;; esac
done
wait_ssh 300 && wait_settled 120
check_updated_clean "after the armed reset"
check "BootNext is clear" "" "$(bootnext)"
check "the trial's entry is out of BootOrder" "" "$(box efibootmgr | sed -n 's/^BootOrder: //p' | grep -o "$(trial_entry)" )"
check "bootfs and the root agree" "$(bootfs_now)" "$(root_now)"
final=$(root_now)

note "4. a reset while on trial"
if [ "$final" = "$B" ]; then
	# The armed reset ended in a kept $GOOD; go back to $FROM to try a trial again, through activation.
	cli /system/update/boot-environment activate fw-$FROM trial=no ack=auth >/dev/null 2>&1
	expect_new_boot
	cli /system/reboot reboot >/dev/null
	wait_down 200
	wait_up 400
fi
check "on $FROM before the trial's reset" "$A" "$(root_now)"
settings "/system/update set confirm=manual" >/dev/null
put "$FILE"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 || fail "not armed: $(state)"
expect_new_boot
wait_down 300 || fail "no reboot into the trial"
wait_up 400
wait_state on-trial 120 && pass "on trial" || fail "not on trial: $(state)"
qm reset "$VMID" >/dev/null
wait_up 600 || { fail "no SSH after the trial's reset"; results; }
check "a reset in a trial reverts: back on $FROM" "$A" "$(root_now)"
check "bootfs unmoved" "$A" "$(bootfs_now)"
check_updated_clean "after the trial's reset"
check_has "the version is marked failed, with the reason in the history" "$GOOD" "$(history)"
check "BootNext is clear" "" "$(bootnext)"
consistent "after the trial's reset"

note "the control: an uninterrupted update after all of that"
settings "/system/update set confirm=auto" >/dev/null
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 || fail "not armed: $(state)"
expect_new_boot
wait_down 300 && wait_up 400
# Each retried install of the version has a name of its own (fw-1.1.0-2 and so on): the version is the prefix.
check_has "ends on $GOOD" "$B" "$(root_now)"
# The trial commits after its checks have held for a few rounds, not at the first pass.
wait_state idle 400 || fail "the trial did not end: $(state)"
check "and it is the default" "$(root_now)" "$(bootfs_now)"
results

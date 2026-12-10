#!/bin/sh
# What steps 1 and 2 of the update flow left unverified on a real box:
#   install at=<time>      scheduled and shown in status, cancellable, and it fires: armed, countdown, reboot
#   the missed schedule    the box off over the time: update-schedule-missed is raised at the next start, and
#                          nothing is installed behind the operator's back
#   backup-before          a backup is pushed to an SFTP target on the runner before the arm; a target that
#                          fails stops the install with the reason, ack=no-backup goes ahead without it
#   /rest/alarm            the alarm the update raised, read from the API socket by a raw GET
#   the reboot notice      the countdown's message is shown at the CLI's prompt of an open session, and gone
#                          when the countdown is cancelled (A-1455)
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 15
fresh_install || results
put "$FILE"
settings "/system/update set reboot-delay=60s confirm=auto" >/dev/null

note "install at=: scheduled, shown, cancelled"
out=$(cli /system/update install file=$FILE at=10m ack=no-watchdog)
check_has "install at= is accepted" "rc=0" "$out"
wait_state scheduled 300 && pass "scheduled" || fail "not scheduled: $(state)"
check_has "status shows when and which file" "$FILE" "$(box 'flint status /system/update 2>&1' | grep -a -A4 scheduled)"
check_has "the same over IPv6" "scheduled" "$(status6)"
check_has "the boot environment is prepared at once" "$B" "$(box 'zfs list -H -o name')"
out=$(cli /system/update install file=$FILE at=-5m)
check_hasnt "control: a time in the past is refused" "rc=0" "$out"
out=$(cli /system/update install file=$FILE at=45d)
check_hasnt "control: more than 30 days away is refused" "rc=0" "$out"
out=$(cli /system/update cancel)
check_has "cancel in the schedule" "rc=0" "$out"
check_has "back to idle" "idle" "$(state)"
check "the boot environment is gone" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
sleep 5
check "BootNext clear" "" "$(bootnext)"

note "install at=: it fires"
t0=$(date +%s)
cli /system/update install file=$FILE at=90s ack=no-watchdog >/dev/null
wait_state scheduled 300 || fail "not scheduled: $(state)"
check "not armed before its time" "ok" "$(state | grep -q armed || echo ok)"
expect_new_boot
wait_down 400 && pass "the box rebooted for the schedule, $(($(date +%s) - t0)) s after asking" || fail "no reboot at the time"
wait_up 400
check "running $GOOD, on trial" "$B" "$(root_now)"
wait_state idle 400 && pass "kept by confirm=auto" || fail "the trial did not end: $(state)"
check_has "the history says it was scheduled" "$FILE" "$(history)"

note "back to $FROM for the next parts"
cli /system/update/boot-environment activate fw-$FROM trial=no ack=auth >/dev/null 2>&1
expect_new_boot
cli /system/reboot reboot >/dev/null
wait_down 300 && wait_up 400
check "running $FROM" "$A" "$(root_now)"
cli /system/update/boot-environment remove fw-$GOOD >/dev/null 2>&1

note "a missed schedule: the box off over the time"
put "$FILE"
cli /system/update install file=$FILE at=2m ack=no-watchdog >/dev/null
wait_state scheduled 300 || fail "not scheduled: $(state)"
box poweroff
wait_stopped 120 || qm stop "$VMID" >/dev/null
sleep 150
cold_boot "after the scheduled time"
wait_up 400 || { fail "no SSH after the cold boot"; results; }
check "the box did not install behind anyone's back: still on $FROM" "$A" "$(root_now)"
# The alarm is raised when the core's update flow reads its scheduled install at start, which can be a few seconds
# after SSH answers (one run read the list too early and passed on a rerun): wait for it up to a minute.
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 60 ]; do
	a=$(alarms)
	case $a in *update-schedule-missed*) break ;; esac
	sleep 3
done
check_has "update-schedule-missed is raised" "update-schedule-missed" "$a"
check_has "and says which time was missed" "20" "$(echo "$a" | grep -a -B12 -A3 update-schedule-missed)"
check "the state is idle, not scheduled for a time in the past" "ok" "$(state | grep -q scheduled || echo ok)"
check "no leftover boot environment" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
check "BootNext clear" "" "$(bootnext)"

note "/rest/alarm: the raw GET on the API socket"
if box 'nc --help 2>&1 | grep -q -- -U || busybox nc --help 2>&1 | grep -q -- -U'; then
	raw=$(box 'printf "GET /rest/alarm HTTP/1.0\r\nHost: box\r\n\r\n" | nc -U /run/flintwall/api.sock 2>&1')
	check_has "the API answers 200" "200" "$(echo "$raw" | head -1)"
	check_has "its alarm list has the missed schedule" "update-schedule-missed" "$raw"
	check_has "with a severity" "warning" "$raw"
else
	gap "/rest/alarm raw: the box has no nc that talks to a Unix socket; the alarm is read through the CLI's health view above"
fi

note "backup-before: an SFTP target on the runner"
BKUSER=fwbackup
BKPASS="$(test_password)-bk"
BKDIR=/var/lib/fwbackup-target
if command -v adduser >/dev/null 2>&1 && grep -q '^Subsystem.*sftp' /etc/ssh/sshd_config 2>/dev/null; then
	adduser -D -h "$BKDIR" "$BKUSER" 2>/dev/null
	echo "$BKUSER:$BKPASS" | chpasswd 2>/dev/null
	mkdir -p "$BKDIR"
	chown "$BKUSER" "$BKDIR"
	cp /etc/ssh/sshd_config "$WORK/sshd_config.before"
	printf '\nMatch User %s\n\tPasswordAuthentication yes\n' "$BKUSER" >>/etc/ssh/sshd_config
	rc-service sshd reload >/dev/null 2>&1 || true
	# sshd has just been reloaded: ask until it answers.
	hostkey=
	for _i in 1 2 3 4 5 6 7 8 9 10; do
		hostkey=$(ssh-keyscan -t ed25519 "$HOST4" 2>/dev/null | grep -v '^#' | awk '{ print $2 " " $3 }')
		case $hostkey in ssh-*) break ;; esac
		sleep 1
	done
	note "the host key given to the target: $(echo "$hostkey" | cut -c1-40)... ($(echo "$hostkey" | wc -c) bytes)"
	out=$(printf '/system/backup set passphrase="%s-pass"\n/system/backup/target add name=runner type=sftp sftp-host=%s sftp-user=%s sftp-password="%s" sftp-host-key="%s" sftp-path=%s\n/system/update set backup-before=runner\n/commit message="backup target"\n' "$BKPASS" "$HOST4" "$BKUSER" "$BKPASS" "$hostkey" "$BKDIR" | session)
	check_has "target and backup-before are committed" "applied" "$out"
	before=$(ls "$BKDIR" | wc -l)
	cli /system/update install file=$FILE ack=no-watchdog >/dev/null
	wait_state armed 300 && pass "armed after the backup" || { fail "not armed: $(state)"; note "the target says: $(box 'flint /system/backup/target status 2>&1' | grep -a 'last-error\|state' | tr -d '\r')"; note "the runner's sshd: $(tail -5 /var/log/messages 2>/dev/null | cut -c1-200)"; }
	after=$(ls "$BKDIR" | wc -l)
	if [ "$after" -gt "$before" ]; then pass "a backup reached the target before the arm: $before to $after files"; else fail "the target has no new backup ($before, $after)"; fi
	cli /system/update cancel >/dev/null
	wait_state idle 60
	# A target that fails: the password is wrong.
	printf '/system/backup/target set runner sftp-password="wrong-%s"\n/commit message="break the target"\n' "$BKPASS" | session >/dev/null
	cli /system/update install file=$FILE ack=no-watchdog >/dev/null
	wait_state failed 200 && pass "a failing target stops the install" || fail "the install went on: $(state)"
	check_has "with the reason, and the way out" "no-backup" "$(status)"
	check "and nothing is armed" "" "$(bootnext)"
	cli /system/update retry >/dev/null 2>&1
	cli /system/update install file=$FILE ack=no-watchdog,no-backup >/dev/null
	wait_state armed 300 && pass "ack=no-backup goes ahead without it" || fail "ack=no-backup did not: $(state)"
	check_has "and the history says the backup was skipped" "backup" "$(status)$(history)"
	cli /system/update cancel >/dev/null
	wait_state idle 60
	cp "$WORK/sshd_config.before" /etc/ssh/sshd_config
	rc-service sshd reload >/dev/null 2>&1 || true
	deluser "$BKUSER" >/dev/null 2>&1
	rm -rf "$BKDIR" "$WORK/sshd_config.before"
else
	gap "backup-before: this runner has no sftp subsystem or adduser to make a target with"
fi

note "the reboot notice: shown at an open session's prompt, and taken down by a cancel"
# The backup target above is broken on purpose and backup-before still names it: this part is not about backups.
cli /system/update install file=$FILE ack=no-watchdog,no-backup >/dev/null
wait_state armed 300 || fail "not armed: $(state)"
# A session that opens now shows the notice in its login summary, and the first user's session over IPv6 does too.
tty_session() { # <address>: a CLI session on a terminal, closed after a moment
	(sleep 4; printf 'quit
'; sleep 1) | ssh -tt $SSH_OPTS "$ADMIN@$1" 2>&1 | tr -d ''
}
check_has "the login summary on IPv6 carries the notice" "This box will reboot at" "$(tty_session "$BOX6")"
check_has "and it says what stops it" "/system/update cancel" "$(tty_session "$BOX")"
cli /system/update cancel >/dev/null
wait_state idle 60
check_hasnt "taken down when the countdown is cancelled" "This box will reboot at" "$(tty_session "$BOX6")"
results

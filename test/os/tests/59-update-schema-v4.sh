#!/bin/sh
# An update across the schema-4 renames. The box is installed from an image built BEFORE them (schema 3,
# version FROM), given a config that sets every renamed setting to a non-default value, in the old words
# and the old names, and a backup file is taken of it. It is updated to this build's release (GOOD, schema
# 4) through the product's own flow, and every value has to read back under its new name and word:
#   /system/backup   schedule-enabled          -> schedule
#   /system/console  serial-enabled / display-enabled -> serial / display
#   off   -> none    log-default-per-source, and a policy's source-connection-limit and -rate
#   never -> none    scrub-schedule, and the SMART short and long test schedules
# The kernel's firewall must hold what it held before, for IPv4 and for IPv6: the per-source rate on the
# pair whose limit was off, the per-source connection count on the pair whose rate was off, and nothing
# for the settings that are none. The old-schema backup file restores on the new box. A revert to the old
# boot environment reads its own schema-3 config, untouched, and a retry migrates it again. Controls: a
# value that did not change its name (a number, a rate, a weekday schedule) reads back as it was, and the
# old names and words are refused on the new box.
#
# Needs: a prepare of the OLD image as FROM (run-all.sh from a worktree of the older commit, build then
# prepare, VERSION=$FROM), then the new commit's releases (the updates stage, GOOD) in $WORK/releases.
# Without the older image (the default run) it says so and passes nothing: TESTS=59-update-schema-v4 and
# FROM_IMAGE=1 say that the older image is there. The reads are over IPv4 as root and over IPv6 as the
# first user.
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
need_checks 90
if [ -z "${FROM_IMAGE:-}" ]; then
	skipped "this test installs the image of a build from before the schema-4 renames; run it with FROM_IMAGE=1 after a prepare of that image"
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
BAKPASS="$(test_password)-schema4"
# the warnings this test's commits raise, acknowledged by name: no backup target, and a commit while on trial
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
# one <path> <field>: a singleton's field as the CLI prints it bare, over IPv4 as root ("ERR: ..." text when refused)
one() { box "flint $1 get $2 2>&1" | tr -d '\r' | head -1; }
# pol <from zone> <field>: a policy row's field, found by its zone
pol() { box "flint /firewall/policy get where from=$1 $2 2>&1" | tr -d '\r' | head -1; }
# the same over IPv6, as the first user (whose CLI is the login shell)
one6() { ADMIN_ADDR=$BOX6 admin "$1 get $2" 2>&1 | tr -d '\r' | head -1; }
pol6() { ADMIN_ADDR=$BOX6 admin "/firewall/policy get where from=$1 $2" 2>&1 | tr -d '\r' | head -1; }
chain() { box "nft list chain inet flintwall pair_$1 2>&1"; }
# kernel <from> <to>: what the pair's chain holds, as five numbers: rate lines (IPv4, IPv6) and count lines (IPv4, IPv6) with the
# value this test set, and every line that has a count over anything.
kernel() {
	_c=$(chain "$1.$2")
	printf 'rate4=%s rate6=%s count4=%s count6=%s anycount=%s' \
		"$(printf '%s\n' "$_c" | grep -a 'limit rate over 20/second burst 40 packets' | grep -a 'ip saddr' | grep -a -v -c 'ip6 saddr')" \
		"$(printf '%s\n' "$_c" | grep -a 'limit rate over 20/second burst 40 packets' | grep -a -c 'ip6 saddr')" \
		"$(printf '%s\n' "$_c" | grep -a 'ct count over 100' | grep -a 'ip saddr' | grep -a -v -c 'ip6 saddr')" \
		"$(printf '%s\n' "$_c" | grep -a 'ct count over 100' | grep -a -c 'ip6 saddr')" \
		"$(printf '%s\n' "$_c" | grep -a -c 'ct count over')"
}
# The expected kernel, written out and not read from the box: the left to right pair (limit off, rate 20/second burst 40) has the rate for both
# families and no count; the right to left pair (limit 100, rate off) has the count for both families and no rate.
WANT_LR="rate4=1 rate6=1 count4=0 count6=0 anycount=0"
WANT_RL="rate4=0 rate6=0 count4=1 count6=1 anycount=2"
console_cmdline() { box 'zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT 2>&1'; }
# Counted on the box: a failed ssh call prints nothing, which is no "0".
console_tty1() { box "zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT 2>&1 | grep -a -c 'console=tty1'"; }

note "the config in the older words, on the older image"
out=$(printf '%s\n' \
	'/firewall/zone add name=left interfaces=eth2' \
	'/firewall/zone add name=right interfaces=eth3' \
	'/firewall/policy add from=left to=right default-action=accept source-connection-limit=off source-connection-rate=20/second:40 log-default-per-source=off' \
	'/firewall/policy add from=right to=left default-action=accept source-connection-limit=100 source-connection-rate=off log-default-per-source=1/second' \
	'/system/disk set scrub-schedule=never' \
	'/system/disk/health set smart-short-test=never smart-long-test="sat 05:30"' \
	"/system/backup set passphrase=\"$BAKPASS\" schedule-enabled=yes" \
	'/system/console set serial-enabled=yes display-enabled=no' \
	'/commit message="older words" acknowledge=W-BAK-1' | session)
echo "$out" | tail -6 | cut -c1-240
check_has "the older words and names are accepted and applied" "rc=0" "$out"
check_hasnt "and nothing was refused" "E-" "$out"
check "older: left to right, the limit is off" off "$(pol left source-connection-limit)"
check "older: left to right, the rate is carried" 20/second:40 "$(pol left source-connection-rate)"
check "older: left to right, the budget is off" off "$(pol left log-default-per-source)"
check "older: right to left, the limit is a number" 100 "$(pol right source-connection-limit)"
check "older: right to left, the rate is off" off "$(pol right source-connection-rate)"
check "older: right to left, the budget is a rate" 1/second "$(pol right log-default-per-source)"
check "older: scrub-schedule is never" never "$(one /system/disk scrub-schedule)"
check "older: smart-short-test is never" never "$(one /system/disk/health smart-short-test)"
check "older: smart-long-test is a weekday and time" "sat 05:30" "$(one /system/disk/health smart-long-test)"
check "older: schedule-enabled is yes" yes "$(one /system/backup schedule-enabled)"
check "older: serial-enabled is yes" yes "$(one /system/console serial-enabled)"
check "older: display-enabled is no" no "$(one /system/console display-enabled)"
check "older: the kernel's command line has no display console" 0 "$(console_tty1)"
check "older, the kernel: left to right has the rate and no count" "$WANT_LR" "$(kernel left right)"
check "older, the kernel: right to left has the count and no rate" "$WANT_RL" "$(kernel right left)"
# The positive control for the kernel reads: another value in the same place reads as another number.
check_hasnt "control: the kernel reads see a difference (the 100 is not in the rate pair)" "ct count over 100" "$(chain left.right)"
REV_OLD=$(box 'flint history 1 2>&1' | sed -n 's/^ *"rev": *\([0-9]*\).*/\1/p' | head -1)
echo "the commit this box is at: $REV_OLD"

note "a backup file of that config, on the older image"
out=$(cli /system/backup create passphrase=\"$BAKPASS\")
check_has "the backup is made" "rc=0" "$out"
BAK=$(box 'flint /system/backup list 2>&1' | grep -a -o '[A-Za-z0-9._-]*\.fwbak' | head -1)
[ -n "$BAK" ] && pass "backup $BAK on the older box" || fail "no backup file listed: $out"
BAKPATH=/config/backup/$BAK
check_has "the file is a schema-3 backup (its header says so)" '"schema-version":3' "$(box "head -c 400 '$BAKPATH' | strings | head -3" 2>&1 | tr -d ' ')"
box "cat '$BAKPATH'" >"$WORK/v3-backup.fwbak"
[ -s "$WORK/v3-backup.fwbak" ] && pass "a copy of the file is kept off the box: $(wc -c <"$WORK/v3-backup.fwbak") bytes" || fail "the copy is empty"

note "a candidate left open in the older words, on the older image (R8-CORE-1: a candidate across a schema move)"
out=$(printf '%s
' '/system/console set serial-enabled=no display-enabled=yes' '/candidate keep' | session)
CAND=$(box 'flint /candidate print 2>&1' | grep -a -oE '[0-9A-Z]{26}' | head -1)
[ -n "$CAND" ] && pass "a candidate is open on the older box: $CAND" || fail "no open candidate: $out"
box "ls /config/candidates; head -c 1500 /config/candidates/$CAND*" 2>&1 | cut -c1-400 | sed 's/^/    journal: /'
check_has "control: it holds its change, in the older names" "1 changes" "$(box 'flint /candidate print 2>&1')"
check "control: the running config is not changed by it" yes "$(one /system/console serial-enabled)"

note "update to $GOOD (this build, schema 4), through the update flow"
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
box "cat >$STAGE/$FILE" <"$REL/$FILE"
printf '/system/update set reboot-delay=5s confirm=manual\n/commit message="update settings"\n' | session | grep -q "rc=0" && pass "settings committed" || fail "update settings"
update_to_trial() { # <label>
	out=$(cli /system/update install file=$FILE ack=no-watchdog)
	check_has "$1: install is accepted" "rc=0" "$out"
	wait_state armed 300 && pass "$1: armed" || fail "$1: not armed: $(state)"
	expect_new_boot
	wait_down 200 && pass "$1: the box went down after the delay" || fail "$1: the box did not reboot"
	wait_ssh 400 && pass "$1: back up" || { fail "$1: no SSH after the reboot"; results; }
	wait_settled 120
	check "$1: running $GOOD" "$B" "$(root_now)"
	wait_state on-trial 120 && pass "$1: on trial, waiting for keep" || fail "$1: state is $(state), not on-trial"
}
update_to_trial "update 1"

# everything_new <label>: each value under its new name and word, over IPv4 and IPv6, and the kernel as before
everything_new() {
	check "$1: the core runs and answers" 1 "$(box 'flint get /system/identity 2>&1' | grep -a -c '"name"')"
	check "$1: left to right, the limit off is none" none "$(pol left source-connection-limit)"
	check "$1: left to right, the rate is carried" 20/second:40 "$(pol left source-connection-rate)"
	check "$1: left to right, the budget off is none" none "$(pol left log-default-per-source)"
	check "$1: right to left, the limit is still 100 (control: a number is not a rename)" 100 "$(pol right source-connection-limit)"
	check "$1: right to left, the rate off is none" none "$(pol right source-connection-rate)"
	check "$1: right to left, the budget is still 1/second (control)" 1/second "$(pol right log-default-per-source)"
	check "$1: scrub-schedule never is none" none "$(one /system/disk scrub-schedule)"
	check "$1: smart-short-test never is none" none "$(one /system/disk/health smart-short-test)"
	check "$1: smart-long-test is still sat 05:30 (control)" "sat 05:30" "$(one /system/disk/health smart-long-test)"
	check "$1: schedule-enabled is now schedule, yes" yes "$(one /system/backup schedule)"
	check "$1: serial-enabled is now serial, yes" yes "$(one /system/console serial)"
	check "$1: display-enabled is now display, no" no "$(one /system/console display)"
	check "$1: over IPv6, as the first user: left to right limit" none "$(pol6 left source-connection-limit)"
	check "$1: over IPv6: right to left rate" none "$(pol6 right source-connection-rate)"
	check "$1: over IPv6: right to left limit (control)" 100 "$(pol6 right source-connection-limit)"
	check "$1: over IPv6: scrub-schedule" none "$(one6 /system/disk scrub-schedule)"
	check "$1: over IPv6: schedule" yes "$(one6 /system/backup schedule)"
	check "$1: over IPv6: display" no "$(one6 /system/console display)"
	check "$1: the kernel, left to right: the rate on both families, no count" "$WANT_LR" "$(kernel left right)"
	check "$1: the kernel, right to left: the count on both families, no rate" "$WANT_RL" "$(kernel right left)"
	check "$1: the kernel's command line still has no display console" 0 "$(console_tty1)"
	check_has "$1: control: the health view answers, so the count below reads something" '"rows"' "$(box 'flint get /system/health 2>&1')"
	check "$1: no alarm about the config" 0 "$(box "flint get /system/health 2>&1 | grep -a -c -i 'migrat'")"
	# The old names and words are not served on the new schema: the same reads give an error, not a value.
	check_has "$1: the old name schedule-enabled is not served" "no field schedule-enabled" "$(one /system/backup schedule-enabled)"
	check_has "$1: the old name serial-enabled is not served" "no field serial-enabled" "$(one /system/console serial-enabled)"
	check_has "$1: the old name display-enabled is not served" "no field display-enabled" "$(one /system/console display-enabled)"
}
note "on trial: the config in the new words and names, the kernel as before"
everything_new "on trial"
note "the open candidate came across the schema move, and commits (R8-CORE-1)"
box "grep -a -i candidate /var/log/flintwalld.log | head -5" 2>&1 | cut -c1-300 | sed 's/^/    core log: /'
check_has "it is still open after the update" "$CAND" "$(box 'flint /candidate print 2>&1')"
out=$(printf '%s
' "/candidate attach $CAND" '/diff' | session)
echo "$out" | head -12 | cut -c1-200
check_has "its changes read in the new names (serial)" "serial" "$out"
check_hasnt "and not in the old names" "serial-enabled" "$out"
check_has "and the new name's own value, the console's display" "display" "$out"
out=$(printf '%s
' "/candidate attach $CAND" '/commit message="the carried candidate" acknowledge='"$ACK" | session)
echo "$out" | tail -3 | cut -c1-200
check_has "the carried candidate commits on the new schema" "rc=0" "$out"
check "its serial is now no (the candidate's value)" no "$(one /system/console serial)"
check "and its display yes" yes "$(one /system/console display)"
printf '/system/console set serial=yes display=no
/commit message="back to the older values" acknowledge='"$ACK"'
' | session >/dev/null
check "put back: serial yes" yes "$(one /system/console serial)"
check "put back: display no" no "$(one /system/console display)"
check_hasnt "control: the old word off is refused now" "rc=0" "$(printf '/firewall/policy set where from=left source-connection-limit=off\n/commit message=old-word\n' | session)"
check_hasnt "control: the old word never is refused now" "rc=0" "$(printf '/system/disk set scrub-schedule=never\n/commit message=old-word\n' | session)"
check_has "control: the new word none is taken" "rc=0" "$(printf '/system/disk set scrub-schedule=none\n/commit message=new-word acknowledge='"$ACK"'\n' | session)"
check "and the storage's own state is untouched" none "$(one /system/disk scrub-schedule)"
# the kernel check can tell: a changed value reads as a changed number
out=$(printf '/firewall/policy set where from=left source-connection-limit=77\n/commit message="a limit on the pair" acknowledge='"$ACK"'\n' | session)
check_has "control: a limit on the first pair is applied" "rc=0" "$out"
check "control: the kernel then shows a count on the first pair, so the reads do see one" 2 "$(chain left.right | grep -a -c 'ct count over 77')"
printf '/firewall/policy set where from=left source-connection-limit=none\n/commit message="the limit none again" acknowledge='"$ACK"'\n' | session >/dev/null
check "and none again takes it out" "$WANT_LR" "$(kernel left right)"

note "revert: the older boot environment reads its own schema-3 config"
expect_new_boot
out=$(cli /system/update revert)
check_has "revert is accepted" "rc=0" "$out"
wait_down 200 || fail "no reboot for the revert"
wait_ssh 400 || { fail "no SSH after the revert"; results; }
wait_settled 120
check "back on $FROM" "$A" "$(root_now)"
check "reverted: the left to right limit is off again" off "$(pol left source-connection-limit)"
check "reverted: the right to left rate is off" off "$(pol right source-connection-rate)"
check "reverted: the budget is off" off "$(pol left log-default-per-source)"
check "reverted: scrub-schedule is never" never "$(one /system/disk scrub-schedule)"
check "reverted: smart-short-test is never" never "$(one /system/disk/health smart-short-test)"
check "reverted: schedule-enabled is yes (the old name)" yes "$(one /system/backup schedule-enabled)"
check "reverted: display-enabled is no (the old name)" no "$(one /system/console display-enabled)"
check "reverted: the kernel, left to right" "$WANT_LR" "$(kernel left right)"
check "reverted: the kernel, right to left" "$WANT_RL" "$(kernel right left)"
check "reverted: over IPv6, the old word" off "$(pol6 left source-connection-limit)"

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
everything_new "second trial"

note "the older backup file restores on the new box"
LISTED=$(box 'flint /system/backup list 2>&1' | grep -a -c "$BAK")
if [ "$LISTED" -ge 1 ]; then
	pass "the older box's backup is listed on the new one"
else
	fail "the backup is not listed on the new box (the config dataset's copy didn't carry it)"
fi
# change values after the update, so that the restore is a real change to read back
out=$(printf '%s\n' \
	'/firewall/policy set where from=left source-connection-limit=55 source-connection-rate=9/second:9 log-default-per-source=2/second' \
	'/system/disk set scrub-schedule="mon 02:00"' \
	'/system/disk/health set smart-short-test="tue 03:00"' \
	'/system/backup set schedule=no' \
	'/commit message="changes after the update" acknowledge='"$ACK"'' | session)
check_has "changes after the update are applied" "rc=0" "$out"
check "after the changes: the limit is 55" 55 "$(pol left source-connection-limit)"
check "and the schedule is off" no "$(one /system/backup schedule)"
out=$(printf '%s\n' "/system/backup restore-preview file=$BAK passphrase=\"$BAKPASS\"" '/commit message="restore the schema-3 backup" acknowledge='"$ACK"'' | session)
echo "$out" | tail -4 | cut -c1-240
check_has "the schema-3 backup is restored and committed" "rc=0" "$out"
check_hasnt "and not refused" "E-BAK" "$out"
check "restored: the limit off is none" none "$(pol left source-connection-limit)"
check "restored: the rate is the file's" 20/second:40 "$(pol left source-connection-rate)"
check "restored: the budget off is none" none "$(pol left log-default-per-source)"
check "restored: right to left, the number is the file's (control)" 100 "$(pol right source-connection-limit)"
check "restored: scrub-schedule never is none" none "$(one /system/disk scrub-schedule)"
check "restored: smart-short-test never is none" none "$(one /system/disk/health smart-short-test)"
check "restored: schedule-enabled yes is schedule yes" yes "$(one /system/backup schedule)"
check "restored: display-enabled no is display no" no "$(one /system/console display)"
check "restored, the kernel: left to right" "$WANT_LR" "$(kernel left right)"
check "restored, the kernel: right to left" "$WANT_RL" "$(kernel right left)"
check "restored, over IPv6: the limit" none "$(pol6 left source-connection-limit)"

note "keep, and the same after a reboot"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
wait_state idle 120 && pass "idle after keep" || fail "state is $(state)"
reboot_box "after keep"
wait_ssh 300 || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "still $GOOD" "$B" "$(root_now)"
everything_new "after keep and a reboot"

note "A-4120: keep-auth for the installed version, whose boot environment never had its schema recorded by an update"
BE=/system/update/boot-environment
echo "    org.flintwall:schema: installed $(box "zfs get -H -o value org.flintwall:schema zroot/ROOT/fw-$FROM 2>&1"), this build $(box "zfs get -H -o value org.flintwall:schema zroot/ROOT/fw-$GOOD 2>&1")"
check "this build's own boot environment records schema 4" 4 "$(box "zfs get -H -o value org.flintwall:schema zroot/ROOT/fw-$GOOD 2>&1")"
out=$(cli $BE activate fw-$FROM preview=yes keep-auth=yes)
echo "$out" | head -n 4 | cut -c1-300
check_hasnt "keep-auth for the older schema is refused at the preview, not shown as kept" "kept: user" "$out"
check_has "and the refusal says what it reads" "config schema version 3" "$out"
check_hasnt "and is an error, not a preview" "rc=0" "$out"
out=$(cli $BE activate fw-$FROM preview=yes)
check_has "control: the same preview without keep-auth is accepted" "rc=0" "$out"
check "a preview moved nothing" "$B" "$(root_now)"
results

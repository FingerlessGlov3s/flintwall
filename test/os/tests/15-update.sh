#!/bin/sh
# M10: updates through fw-update, as root by key (A-349). T-UPD-3 (refused files), T-UPD-4 (a failing
# health check reverts), T-UPD-1 (boot failures revert by themselves), T-UPD-7 (the security floor),
# T-UPD-12 (the trial's entry afterwards) and T-UPD-17 (retention), with a good update committing as
# the control for every revert. Faults come from broken releases signed with the lab key, never from
# hooks in the image, and what happens before the OS is read from the serial console.
#
# Needs, in $WORK/releases on the Proxmox host (made with the release signing tooling):
# lab.pub, other.pub, and the .fwi files named below. The box starts on version $FROM.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 40
FROM=${FROM:-1.0.0}
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM: run prepare with VERSION=$FROM"; results; }
REL=$WORK/releases
# Always a fresh install of $FROM from the image prepare fetched: a box an earlier run left behind
# carries that run's fw-update and its keys (round 9 ran on round 8's box).
note "a fresh install of $FROM"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot || results
check "on $FROM, installed from its image" "zroot/ROOT/fw-$FROM" "$(root_now)"
check "with this build's fw-update, not an older image's" "$(cat "$REL/fw-update.sha256" 2>/dev/null)" "$(box 'sha256sum /usr/sbin/fw-update | cut -d" " -f1')"

GOOD=${GOOD:-1.1.0}
A=zroot/ROOT/fw-$FROM
STAGE=/var/lib/flintwall/staging
[ -s "$REL/lab.pub" ] || { fail "no $REL/lab.pub: see m10-test-request.md"; results; }

expect_root() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		[ "$(root_now 2>/dev/null)" = "$1" ] && return 0
		sleep 3
	done
	return 1
}
fwu() { box "/usr/sbin/fw-update $*"; }
put() { box "cat >$STAGE/$1" <"$REL/$1"; }
trial_entry() { box efibootmgr | sed -n 's/^Boot\([0-9A-F]\{4\}\)\*\{0,1\} Flintwall trial.*/\1/p'; }
datasets() { box 'zfs list -H -o name -t all | sort'; }
# console_fwu <fw-update's arguments> [nowait]: fw-update as a person at the serial console runs it,
# from the root shell /system/shell gives there, typing back the one-time code the console shows
# (A-810). Prints what the console showed. With nowait it doesn't wait for the end, as an activation
# through a trial reboots.
console_fwu() {
	serial_root "$(test_password)" "console: fw-update $1" >/dev/null || {
		echo "no root shell on serial"
		return 1
	}
	serial_send "/usr/sbin/fw-update $1; echo FWU\$((40+2))=\$?\r"
	if ! serial_wait 'type [0-9]{8} where fw-update asks' 60 >/dev/null; then
		echo "no code on the console:"
		serial_since | tr -d '\r' | tail -20
		return 1
	fi
	_code=$(serial_since | tr -d '\r' | sed -n 's/.*type \([0-9]\{8\}\) where fw-update asks.*/\1/p' | tail -1)
	serial_send "$_code\r"
	[ -z "${2:-}" ] || return 0
	serial_wait 'FWU42=[0-9]+' 300 >/dev/null
	serial_since | tr -d '\r'
	serial_root_exit
}
# A backup made now, on $FROM, and a change committed after it, so restoring it is a real change.
BAKPASS="$(test_password)-backup"
IDENT=$(admin '/system/identity get name' | tr -d '\r')
restore_backup() {
	admin 2>&1 <<EOF
/system/backup restore-preview file=$1 passphrase="$BAKPASS"
/commit message="test 15: a backup from before the floor rose"
EOF
	[ "$(admin '/system/identity get name' | tr -d '\r')" = "$IDENT" ] && echo "RESTORED$((40 + 2))"
}

note "setup: the lab's key, trusted as an operator key (A-604)"
check "the image itself trusts no project key yet" "" "$(box "grep -v '^#' /usr/share/flintwall/update/keys | grep -c key= | sed s/^0\$//")"
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
check_has "status lists it as an operator key" "operator image,index testing" "$(fwu status)"
note "staging: $(box 'zfs get -H -o property,value,source exec,setuid,devices,mountpoint zroot/data/update | tr "\t\n" " ;"')"
note "staging's mount: $(box "awk '\$1 == \"zroot/data/update\"' /proc/mounts")"
for o in noexec nosuid nodev; do
	check_has "staging is mounted $o" ",$o," ",$(box "awk '\$1 == \"zroot/data/update\" { print \$4 }' /proc/mounts"),"
done
# Rounds 9 and 10 read "on temporary" for all three with the mount noexec, nosuid, nodev, even after
# zfs mounted it again. "temporary" is zfs's word for a value from the mount, not the dataset, so the
# stored properties are read with the dataset unmounted, where nothing is temporary. The same read,
# mounted, of the other runtime datasets is printed beside it, to show whether they read the same way.
for ds in zroot/data/state zroot/data/log "zroot/data/config-fw-$FROM"; do
	note "mounted, for comparison: $ds: $(box "zfs get -H -o property,value,source exec,setuid,devices $ds | awk '{ printf \"%s %s %s;\", \$1, \$2, \$3 }'")"
done
note "mounted: zroot/data/update: $(box "zfs get -H -o property,value,source exec,setuid,devices zroot/data/update | awk '{ printf \"%s %s %s;\", \$1, \$2, \$3 }'")"
# Its errors are kept: round 12 read nothing here, which hid whether the unmount was refused.
stored=$(box "zfs unmount zroot/data/update 2>&1 || zfs unmount -f zroot/data/update 2>&1; zfs get -H -o property,value,source exec,setuid,devices zroot/data/update 2>&1 | awk '{ printf \"%s %s %s;\", \$1, \$2, \$3 }'; zfs mount zroot/data/update 2>&1")
check "stored, read unmounted: exec, setuid and devices off, set locally by the installer" "exec off local;setuid off local;devices off local;" "$stored"
check "and it's mounted again" "/var/lib/flintwall/staging" "$(box "awk '\$1 == \"zroot/data/update\" { print \$2 }' /proc/mounts")"
for o in noexec nosuid nodev; do
	check_has "mounted $o from those" ",$o," ",$(box "awk '\$1 == \"zroot/data/update\" { print \$4 }' /proc/mounts"),"
done
check "and holds 1 GiB at most" 1073741824 "$(box 'zfs get -Hp -o value quota zroot/data/update')"

note "T-UPD-3: each refused file is refused with its code, and leaves nothing behind"
put "flintwall-$GOOD-x86_64.fwi"
before=$(datasets)
order=$(box efibootmgr | sed -n 's/^BootOrder: //p')
out=$(fwu verify "$STAGE/flintwall-$GOOD-x86_64.fwi" 2>&1)
check_has "the control: the untampered file verifies" "version=$GOOD" "$out"
for t in payload:E-UPDATE-PAYLOAD manifest:E-UPDATE-SIG slot:E-UPDATE-SIG magic:E-UPDATE-FORMAT format2:E-UPDATE-FORMAT truncated:E-UPDATE-PAYLOAD wrongkey:E-UPDATE-KEY stable:E-UPDATE-KEY; do
	name=${t%%:*} code=${t#*:}
	f=bad-$name.fwi
	[ -s "$REL/$f" ] || { fail "no $REL/$f"; continue; }
	put "$f"
	out=$(fwu install "$STAGE/$f" -no-reboot 2>&1)
	check_has "$name refused with $code" "$code" "$out"
	box "rm -f $STAGE/$f"
done
check "no dataset was made or left" "$before" "$(datasets)"
check "no BootNext" "" "$(box efibootmgr | grep '^BootNext')"
check "BootOrder unchanged" "$order" "$(box efibootmgr | sed -n 's/^BootOrder: //p')"

note "a migration the new version can't do stops the install before anything is armed"
put flintwall-1.1.1-badmigrate-x86_64.fwi
out=$(fwu install "$STAGE/flintwall-1.1.1-badmigrate-x86_64.fwi" -no-reboot -ack no-watchdog 2>&1)
check_has "refused with E-UPDATE-MIGRATION" "E-UPDATE-MIGRATION" "$out"
check "nothing left behind" "$before" "$(datasets)"

note "one state-changing fw-update at a time; a second is refused at once with E-UPDATE-BUSY"
LOCK=/run/flintwall/update/fw-update.lock
# The holder is a shell of our own that takes flock(2) on fd 9 and keeps it; its pid is recorded, and
# it is released by killing that exact pid (never by pattern). Its sleeps close fd 9, so the lock
# lives and dies with the shell alone.
lock_free() { [ "$(box "flock -x -n $LOCK true >/dev/null 2>&1; echo \$?")" = 0 ]; }
hold_lock() {
	box "rm -f /tmp/holder.pid; mkdir -p /run/flintwall/update; nohup sh -c 'exec 9>$LOCK; flock -x 9 || exit 1; echo \$\$ >/tmp/holder.pid; while :; do sleep 1 9>&-; done' >/dev/null 2>&1 &"
	_t=$(date +%s)
	until [ -n "$(box 'cat /tmp/holder.pid 2>/dev/null')" ] || [ $(($(date +%s) - _t)) -ge 10 ]; do sleep 1; done
}
# release_lock: kills the recorded holder, then waits (bounded) until the lock is free; always safe to
# call again. It is called after the checks that need the lock held, whatever they found.
release_lock() {
	_p=$(box 'cat /tmp/holder.pid 2>/dev/null')
	[ -z "$_p" ] || box "kill $_p 2>/dev/null; true"
	_t=$(date +%s)
	until lock_free || [ $(($(date +%s) - _t)) -ge 5 ]; do sleep 1; done
	if ! lock_free && [ -n "$_p" ]; then
		box "kill -9 $_p 2>/dev/null; true"
		_t=$(date +%s)
		until lock_free || [ $(($(date +%s) - _t)) -ge 5 ]; do sleep 1; done
	fi
	box 'rm -f /tmp/holder.pid'
	lock_free
}
if box 'command -v flock' >/dev/null 2>&1; then
	hold_lock
	check "control: the holder has the lock (a non-blocking lock is refused)" 1 "$(box "flock -x -n $LOCK true >/dev/null 2>&1; echo \$?")"
	out=$(box "/usr/sbin/fw-update cancel 2>&1; echo rc=\$?")
	check_has "cancel while it is held: refused with E-UPDATE-BUSY" "E-UPDATE-BUSY" "$out"
	check_hasnt "and not with success" "rc=0" "$out"
	out=$(box "/usr/sbin/fw-update install $STAGE/flintwall-$GOOD-x86_64.fwi -no-reboot -check -ack no-watchdog 2>&1; echo rc=\$?")
	check_has "install while it is held: refused with E-UPDATE-BUSY" "E-UPDATE-BUSY" "$out"
	for c in "keep" "revert" "retain 3" "be activate fw-nothing" "be remove fw-nothing" "be pin fw-nothing"; do
		check_has "$c while it is held: refused with E-UPDATE-BUSY" "E-UPDATE-BUSY" "$(box "/usr/sbin/fw-update $c 2>&1")"
	done
	out=$(box "/usr/sbin/fw-update status 2>&1; echo rc=\$?")
	check_has "status works while it is held" "rc=0" "$out"
	out=$(box "/usr/sbin/fw-update be list 2>&1; echo rc=\$?")
	check_has "be list works while it is held" "rc=0" "$out"
	out=$(box "/usr/sbin/fw-update verify $STAGE/flintwall-$GOOD-x86_64.fwi 2>&1; echo rc=\$?")
	check_has "verify works while it is held" "rc=0" "$out"
	check_hasnt "and none of the three says busy" "E-UPDATE-BUSY" "$(fwu status 2>&1; fwu be list 2>&1)"
	if release_lock; then pass "the holder was killed by its recorded pid, and the lock is free again"; else fail "the lock is still held after killing the holder"; fi
	check_hasnt "positive control: cancel is not refused for the lock now" "E-UPDATE-BUSY" "$(box '/usr/sbin/fw-update cancel 2>&1')"
else
	gap "the box has no flock, so fw-update's lock is only tried with two real installs, below"
fi
# (b) the positive controls with no lock held: a real install -check is not refused, completes, and
# leaves no dataset and no extraction directory in staging. (A race between two real installs is not
# tried: an extraction can finish before the second starts, so the holder above is the proof.)
out=$(fwu install "$STAGE/flintwall-$GOOD-x86_64.fwi" -no-reboot -check -ack no-watchdog 2>&1; echo rc=$?)
check_hasnt "positive control: with no lock held, an install is not refused for it" "E-UPDATE-BUSY" "$out"
check_has "and it completes" "rc=0" "$out"
check "staging holds no extraction directory" "" "$(box "find $STAGE -mindepth 1 -maxdepth 1 -type d ! -name '.*'")"
check "and it cleaned up after itself" "$before" "$(datasets)"


# A broken release, armed and booted: it has to come back to $FROM by itself, and say why.
revert_case() {
	name=$1 file=$2 why=$3 wait=$4
	shift 4
	note "$name"
	put "$file"
	out=$(fwu install "$STAGE/$file" -no-reboot -ack no-watchdog "$@" 2>&1)
	be=$(fwu status | sed -n 's/.*"be": "\(fw-[^"]*\)".*/\1/p' | head -1)
	[ -n "$be" ] || { fail "$name: nothing armed: $out"; return; }
	# The status's record is the last one, an earlier case's when this install armed nothing (updatefix,
	# round 1), so the install's own words are said.
	box efibootmgr | grep -q '^BootNext' || note "$name: the install armed nothing: $(echo "$out" | tail -5 | tr '\n' ' ' | cut -c1-600)"
	entry=$(trial_entry)
	check "$name: armed on the trial entry" "$entry" "$(box efibootmgr | sed -n 's/^BootNext: //p')"
	check "$name: bootfs still $FROM" "$A" "$(bootfs_now)"
	t0=$(date +%s)
	reboot_box "$name"
	# DURING: a command run on the box while the trial is under way.
	if [ -n "${DURING:-}" ]; then
		expect_root "zroot/ROOT/$be" 120 && wait_ssh 60 >/dev/null && eval "$DURING"
	fi
	if expect_root "$A" "$wait"; then pass "$name: back on $FROM by itself, $(($(date +%s) - t0)) s after the reboot"; else fail "$name: not back after $wait s: $(root_now)"; fi
	wait_ssh 60 >/dev/null
	check "$name: marked failed" failed "$(box "zfs get -H -o value org.flintwall:trial zroot/ROOT/$be")"
	check_has "$name: the alarm says why" "$why" "$(box cat /var/lib/flintwall/update/alarm.json)"
	check_has "$name: the boot line for it is an alarm, at error level (A-859)" "flintwall: ALARM: update: " "$(box "dmesg -r | grep '^<11>.*flintwall: .*update: '")"
	check_hasnt "$name: the trial's entry is out of BootOrder" "$entry" "$(box efibootmgr | sed -n 's/^BootOrder: //p')"
	check "$name: no BootNext left" "" "$(box efibootmgr | grep '^BootNext')"
	check "$name: bootfs unmoved" "$A" "$(bootfs_now)"
	check "$name: TRIAL.EFI boots the normal menu now" "" "$(box 'd=$(mktemp -d); mount -t vfat -o ro $(zpool list -vHP zroot | awk "\$1 ~ /^\\/dev\\// { print \$1 }" | head -1 | sed -E "s/p?[0-9]+\$//")1 $d 2>/dev/null || mount -t vfat -o ro /dev/sda1 $d; fw-platform efi-cmdline get $d/EFI/ZBM/TRIAL.EFI | grep -o "zbm.prefer=[^ ]*"; umount $d')"
	check_has "$name: history has it" '"result": "failed"' "$(fwu status -history 1)"
	box "rm -f $STAGE/$file; /usr/sbin/fw-update be remove $be" >/dev/null || fail "$name: removing $be"
}

# T-UPD-4: the core never answers, so the health check fails at its timeout and reboots.
revert_case "T-UPD-4, a core that exits" flintwall-1.1.1-nocore-x86_64.fwi "health check core" 400 -timeout 90s -grace 60s
check_has "the serial console saw the menu arm the timer" "flintwall-zbm: watchdog armed" "$(serial_since)"
# T-UPD-1, each failure the boot spike forced, from a broken file.
revert_case "T-UPD-1, a kernel panic" flintwall-1.1.1-panic-x86_64.fwi "never reached its operating system" 300
revert_case "T-UPD-1, a hang in early boot" flintwall-1.1.1-hang-x86_64.fwi "never reached its operating system" 300
# A trial under way doesn't hold fw-update's lock, so revert (and keep) are not refused as busy.
DURING='out=$(box "/usr/sbin/fw-update revert 2>&1; echo rc=\$?"); check_hasnt "revert during a trial is not refused as busy" "E-UPDATE-BUSY" "$out"; check_has "revert during a trial is accepted" "rc=0" "$out"; check_hasnt "keep during a trial is not refused as busy" "E-UPDATE-BUSY" "$(box "/usr/sbin/fw-update keep 2>&1")"' 	revert_case "T-UPD-1, a health check that hangs, with revert and keep asked during it" flintwall-1.1.1-checkhang-x86_64.fwi "no shutdown" 300
revert_case "T-UPD-1, a health check that hangs" flintwall-1.1.1-checkhang-x86_64.fwi "no shutdown" 300
revert_case "T-UPD-1, no kernel" flintwall-1.1.1-nokernel-x86_64.fwi "never reached its operating system" 300

note "a pending version chosen at the menu isn't a trial, isn't committed, and is fed (M10's audit, item 17)"
put "flintwall-$GOOD-x86_64.fwi"
fwu install "$STAGE/flintwall-$GOOD-x86_64.fwi" -no-reboot -ack no-watchdog >/dev/null 2>&1
be=fw-$GOOD
box efibootmgr -q -N
box "zpool set bootfs=zroot/ROOT/$be zroot"
reboot_box "pending, chosen as bootfs"
expect_root "zroot/ROOT/$be" 120 && pass "booted the pending version by bootfs" || fail "not on $be: $(root_now)"
wait_settled
check "not committed" pending "$(box "zfs get -H -o value org.flintwall:trial zroot/ROOT/$be")"
check "fed as a normal boot" "$(box 'ls /sys/class/watchdog | wc -l')" "$(box 'pidof watchdog | wc -w')"
check "no health check ran" "" "$(box 'pidof fw-update')"
box "zpool set bootfs=$A zroot"
reboot_box "back to $FROM"
expect_root "$A" 120 || fail "not back on $FROM"
wait_ssh 60 >/dev/null
fwu cancel >/dev/null 2>&1 || box "/usr/sbin/fw-update be remove $be" >/dev/null

note "a backup on $FROM, before the floor rises, then a change after it"
out=$(admin "/system/backup create passphrase=\"$BAKPASS\"" 2>&1)
BACKUP=$(admin '/system/backup list' 2>&1 | grep -o '[A-Za-z0-9._-]*\.fwbak' | head -1)
[ -n "$BACKUP" ] && pass "backup $BACKUP made" || fail "no backup made: $out"
out=$(admin 2>&1 <<EOF
/system/identity set name=fw-after-backup
/commit message="test 15: a change after the backup"
EOF
)
check "the change after it is committed" fw-after-backup "$(admin '/system/identity get name' | tr -d '\r')"

note "the control: the good release commits, its -floor copy, which carries the floor 1.0.5"
box "rm -f $STAGE/flintwall-$GOOD-x86_64.fwi"
put "flintwall-$GOOD-floor-x86_64.fwi"
check "no floor before it" "" "$(box "cat /var/lib/flintwall/update/security-floor 2>/dev/null")"
out=$(fwu install "$STAGE/flintwall-$GOOD-floor-x86_64.fwi" -no-reboot -ack no-watchdog 2>&1) || fail "install: $out"
# The name the update gave it, from its record: a second boot environment of one version is
# fw-<version>-2 (round 12).
B=zroot/ROOT/$(fwu status | sed -n 's/.*"be": "\(fw-[^"]*\)".*/\1/p' | head -1)
[ "$B" != zroot/ROOT/ ] || fail "the good release armed nothing"
entry=$(trial_entry)
t0=$(date +%s)
reboot_box "the good release"
expect_root "$B" 120 && pass "on the trial of $GOOD" || fail "not on the trial: $(root_now)"
wait_ssh 60 >/dev/null
_t=$(date +%s)
while [ "$(box "zfs get -H -o value org.flintwall:trial $B")" = pending ] && [ $(($(date +%s) - _t)) -lt 360 ]; do sleep 5; done
check "committed" committed "$(box "zfs get -H -o value org.flintwall:trial $B")"
check "bootfs is the new version" "$B" "$(bootfs_now)"
check_hasnt "the trial's entry is out of BootOrder (T-UPD-12)" "$entry" "$(box efibootmgr | sed -n 's/^BootOrder: //p')"
# The mark reads committed as soon as the commit moves the default; the menus, the record, retention and
# the hand-over follow, and the health check exits after the hand-over. So the feeders are counted once
# it has exited, not while it may still be writing the ESPs.
_t=$(date +%s)
while [ -n "$(box 'pidof fw-update')" ] && [ $(($(date +%s) - _t)) -lt 120 ]; do sleep 2; done
check "the health check has finished" "" "$(box 'pidof fw-update')"
feeders=$(box 'pidof watchdog | wc -w')
check "one watchdog feeder after the hand-over" "$(box 'ls /sys/class/watchdog | wc -l')" "$feeders"
[ "$feeders" != 0 ] || note "no feeder: $(box 'rc-service fw-watchdog status 2>&1; ls /run/fw-watchdog-*.pid 2>&1; tail -n 15 /var/log/flintwall-update.log; grep -i watchdog /var/log/flintwall-boot.log | tail -n 8' | tr '\n' ' ' | cut -c1-1500)"
check "module loading sealed" 1 "$(box cat /proc/sys/kernel/modules_disabled)"
status=$(fwu status -history 1)
check_has "history: committed" '"result": "committed"' "$status"
up=$(echo "$status" | sed -n 's/.*"up-at": "\(.*\)".*/\1/p' | head -1)
reb=$(echo "$status" | sed -n 's/.*"reboot-at": "\(.*\)".*/\1/p' | head -1)
[ -n "$up" ] && [ -n "$reb" ] && pass "downtime recorded: from $reb to forwarding at $up (T-UPD-18 in a VM)" || fail "no downtime recorded"
check "the old version is kept" "$A" "$(box "zfs list -H -o name $A")"
check "and its config, unchanged" "zroot/data/config-fw-$FROM" "$(box "zfs list -H -o name zroot/data/config-fw-$FROM")"
# The new config is named for the boot environment, which is fw-<version>-2 when an earlier
# failed attempt of the version is still kept.
BN=${B##*/}
check_has "the new config is a clone of the old one's update snapshot" "zroot/data/config-fw-$FROM@update-$BN" "$(box "zfs get -H -o value origin zroot/data/config-$BN")"
check "the root is the image's, checked against @image" "" "$(box "zfs diff $B@image 2>&1")"
# zfs diff needs the dataset mounted the zfs way, which a root mounted by the initramfs isn't (round 11). written is
# the space written since the last snapshot, @image. Round 12 read 8192: the readonly property is set
# after @image, and zfs writes a little metadata with it, so a bound, 1 MiB, far below any file. A
# changed program is far more.
written=$(box "zfs get -Hp -o value written $B")
note "written since @image: $written bytes"
[ -n "$written" ] && [ "$written" -le 1048576 ] && pass "the root is the image's: $written bytes written since @image, under 1 MiB" || fail "the root changed since @image: $written bytes"
note "T-UPD-7: the security floor (A-810). $GOOD carried 1.0.5, which the commit kept"
FLOOR=/var/lib/flintwall/update/security-floor
check "the floor is the committed release's" 1.0.5 "$(box cat $FLOOR)"
check_has "status shows it" '"security-floor": "1.0.5"' "$status"
put "flintwall-1.0.4-x86_64.fwi"
put "flintwall-1.0.9-x86_64.fwi"
out=$(fwu install "$STAGE/flintwall-1.0.4-x86_64.fwi" -no-reboot -check -ack no-watchdog 2>&1)
check_has "1.0.4, below the floor, with a higher counter: refused" "E-UPDATE-FLOOR" "$out"
out=$(fwu install "$STAGE/flintwall-1.0.9-x86_64.fwi" -no-reboot -check -ack no-watchdog 2>&1)
check_hasnt "the control: 1.0.9, an ordinary downgrade above the floor, isn't refused for it" "E-UPDATE-FLOOR" "$out"
check_has "and its check goes through, the downgrade shown as a warning" '"name": "version"' "$out"
check "nothing is left of the check" "" "$(box 'zfs list -H -o name zroot/ROOT/fw-1.0.9 2>/dev/null')"
out=$(box "/usr/sbin/fw-update install $STAGE/flintwall-1.0.4-x86_64.fwi -check -below-floor -ack no-watchdog </dev/null" 2>&1)
check_has "-below-floor over SSH with no terminal: refused" "isn't a terminal" "$out"
# A terminal over SSH, as someone remote would have: the code goes to the console, never here, so a
# guess is all they have.
out=$(printf '00000000\n' | ssh -tt $SSH_OPTS "root@$BOX" "/usr/sbin/fw-update install $STAGE/flintwall-1.0.4-x86_64.fwi -check -below-floor -ack no-watchdog" 2>&1)
check_has "-below-floor over SSH with a terminal: asked for the console's code" "local console" "$out"
check_has "and a wrong code is refused" "isn't the one on the console" "$out"
check "nothing went below the floor" "" "$(box "cat /var/lib/flintwall/update/below-floor.log 2>/dev/null")"
out=$(console_fwu "install $STAGE/flintwall-1.0.4-x86_64.fwi -check -below-floor -ack no-watchdog")
check_has "the control: at the serial console, with the code it shows, the check goes through" "FWU42=0" "$out"
check_has "the console showed why" "goes below the security floor" "$out"
check_has "recorded" '"version":"1.0.4","floor":"1.0.5"' "$(box cat /var/lib/flintwall/update/below-floor.log)"
check_has "and raised" "update-below-floor" "$(box cat /var/lib/flintwall/update/alarm.json)"
check "the floor stays 1.0.5" 1.0.5 "$(box cat $FLOOR)"

note "a backup taken before the floor rose, restored now, doesn't lower it"
out=$(restore_backup "$BACKUP")
check_has "the backup from $FROM restored and committed" "RESTORED42" "$out"
check "the floor stays 1.0.5 after the restore" 1.0.5 "$(box cat $FLOOR)"
out=$(fwu install "$STAGE/flintwall-1.0.4-x86_64.fwi" -no-reboot -check -ack no-watchdog 2>&1)
check_has "and 1.0.4 is still refused" "E-UPDATE-FLOOR" "$out"
box "rm -f $STAGE/flintwall-1.0.4-x86_64.fwi $STAGE/flintwall-1.0.9-x86_64.fwi"

note "going back to $FROM, below the floor: refused over SSH, then confirmed at the console"
out=$(fwu be activate "fw-$FROM" -no-trial 2>&1)
check_has "activate $FROM over SSH: refused" "E-UPDATE-FLOOR" "$out"
check "and the default is still $GOOD" "$B" "$(bootfs_now)"
out=$(console_fwu "be activate fw-$FROM -no-trial -below-floor")
check_has "the control: at the console, confirmed" "FWU42=0" "$out"
# activate -no-trial makes it the default at once, with no trial armed: it succeeds, which round 13's
# check had backwards. Then the default is put back, so the trial path is what's tested next.
check "activate with no trial: $FROM is the default at once" "$A" "$(bootfs_now)"
check "and nothing is armed" "" "$(box efibootmgr | grep '^BootNext')"
box "zpool set bootfs=$B zroot"
console_fwu "be activate fw-$FROM -below-floor" nowait >/dev/null
wait_down 150 >/dev/null
expect_root "$A" 200 && pass "back on $FROM through a trial" || fail "not on $FROM: $(root_now)"
wait_ssh 60 >/dev/null
_t=$(date +%s)
while [ "$(box "zfs get -H -o value org.flintwall:trial $A")" = pending ] && [ $(($(date +%s) - _t)) -lt 360 ]; do sleep 5; done
check "$FROM committed again" "$A" "$(bootfs_now)"
check "the floor stays 1.0.5 on $FROM, whose image has none" 1.0.5 "$(box cat $FLOOR)"
check "both activations below the floor are recorded" 2 "$(box "grep -c '\"what\":\"activate\"' /var/lib/flintwall/update/below-floor.log")"
check "$FROM runs its own config" "zroot/data/config-fw-$FROM" "$(box "awk '\$2 == \"/config\" { print \$1 }' /proc/mounts")"

note "T-UPD-17: retention, with keep 1"
# keep-versions counts previous versions: every boot environment but the running one, the default,
# pinned ones, and ones prepared or on trial. The newest by install time are kept. Here the previous
# versions are the good release, $B, and anything earlier of the same version the test left, such as
# fw-$GOOD from the menu case: keep 1 keeps $B, the newest, and removes the rest (round 13).
prev=$(box "zfs list -H -o name -d 1 zroot/ROOT | grep '^zroot/ROOT/' | grep -vx '$A'" | sort | tr '\n' ' ')
note "previous versions before: $prev"
out=$(fwu retain 1 2>&1)
note "retain 1: $out"
check "keep 1 leaves the newest previous version, $B" "$B" "$(box "zfs list -H -o name -d 1 zroot/ROOT | grep '^zroot/ROOT/' | grep -vx '$A'")"
check "and the running version" "$A" "$(box "zfs list -H -o name $A")"
for be in $prev; do
	[ "$be" = "$B" ] || check "an older previous version, $be, removed with its config" "" "$(box "zfs list -H -o name $be zroot/data/config-${be##*/} 2>/dev/null")"
done
results

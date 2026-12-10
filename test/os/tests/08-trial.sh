#!/bin/sh
# The seams M10 builds on. M1 has no update path, so these steps are done by hand. What's real is the
# image: its watchdog service, its hook in ZFSBootMenu, its sealing and its boot entries. Everything
# here must fall back to the committed version with no action from outside.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
serial_start
ensure_box

A=zroot/ROOT/fw-$IMG_VERSION
B=fw-trial-b

expect_root() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		[ "$(root_now 2>/dev/null)" = "$1" ] && return 0
		sleep 2
	done
	return 1
}

note "a clean start: a normal boot runs its full course, with no reset, for longer than any timer"
serial_mark "normal boot, idle"
id0=$(boot_id_now)
qm stop "$VMID" >/dev/null
wait_stopped 20
cold_boot "normal boot, idle"
wait_ssh 120 || fail "no SSH"
id1=$(boot_id_now)
sleep 200
check "no reset in 200 s on a normal boot, feeding the watchdog" "$id1" "$(boot_id_now)"
check "fed by one process each" "$(box 'ls /sys/class/watchdog | wc -l')" "$(box 'pidof watchdog | wc -w')"
check_has "and the VM's driver is bound" i6300ESB "$(box 'cat /sys/class/watchdog/*/identity')"
check "the kernel isn't feeding it itself" 0 "$(box 'cat /sys/module/watchdog/parameters/handle_boot_enabled | sed s/N/0/')"

note "the boot menu waits as long as anyone wants, with its timer armed and fed"
serial_mark "sitting at the menu"
box reboot 2>/dev/null
serial_wait "Booting zroot/ROOT/fw-$IMG_VERSION in" 90 >/dev/null || fail "no countdown"
serial_send '\033'
serial_wait 'Boot Environment|boot environment|ENTER' 20 >/dev/null || fail "no menu"
check_has "the hook found a timer in the menu's kernel" "flintwall-zbm: watchdog:" "$(serial_since)"
check_has "armed, and fed from the menu's stage" "active, timeout 120 s, fed until kexec" "$(serial_since | grep -a 'flintwall-zbm: watchdog:')"
serial_mark "the wait at the menu"
sleep 200
n=$(serial_since | grep -ac 'BdsDxe: starting')
check "no reset in 200 s at the menu" 0 "$n"
serial_send '\r'
wait_ssh 90 && pass "and Enter boots" || fail "no boot after 200 s at the menu"
# What would happen with no feeding is the trial test below: an armed timer with nothing feeding it
# resets the box.

note "a trial: BootNext reaches it, and a plain reboot from it goes back"
make_be "$B"
arm_trial "$B"
check "bootfs stays on the old version" "$A" "$(bootfs_now)"
ORDER=$(box efibootmgr | sed -n 's/^BootOrder: //p')
ENTRY=$(box efibootmgr | sed -n 's/^BootNext: //p')
check_hasnt "the trial's entry is outside BootOrder" "$ENTRY" "$ORDER"
reboot_box "trial, plain reboot"
T0=$(date +%s)
if expect_root "zroot/ROOT/$B" 90; then pass "running the trial, $(($(date +%s) - T0)) s after reboot"; else fail "not on the trial: $(root_now)"; fi
# SSH answers in the boot runlevel, before the default one has run fw-seal: what sealing does on a
# trial is only read once it has had its turn.
wait_settled
check "BootCurrent is the trial's entry" "$ENTRY" "$(box efibootmgr | sed -n 's/^BootCurrent: //p')"
check "the firmware has cleared BootNext" "" "$(box efibootmgr | grep '^BootNext')"
check "BootOrder hasn't moved" "$ORDER" "$(box efibootmgr | sed -n 's/^BootOrder: //p')"
check "the mark is pending" pending "$(box "zfs get -H -o value org.flintwall:trial zroot/ROOT/$B")"
check_has "the hook armed the watchdog" "flintwall-zbm: watchdog armed" "$(serial_since)"
check_has "with stop_on_reboot off" "stop_on_reboot 0" "$(serial_since | grep -a 'flintwall-zbm')"
check "no driver is loaded on a trial" 0 "$(box "grep -cE '^(i6300esb|iTCO_wdt|it87_wdt) ' /proc/modules")"
check "nothing feeds it" 0 "$(box 'pidof watchdog | wc -w')"
check "and sealing waits" 0 "$(box cat /proc/sys/kernel/modules_disabled)"
check "the trial uses its own config" "zroot/data/config-$B" "$(box "awk '\$2 == \"/config\" { print \$1 }' /proc/mounts")"
reboot_box "plain reboot from a trial"
if expect_root "$A" 90; then pass "back on the old version by a plain reboot"; else fail "not back: $(root_now)"; fi
check "bootfs is unmoved" "$A" "$(bootfs_now)"

note "a trial left alone: nothing feeds it, the timer runs out, and the box comes back by itself"
arm_trial "$B"
reboot_box "trial, watchdog"
expect_root "zroot/ROOT/$B" 90 && pass "running the trial" || fail "not on the trial"
serial_mark "trial idle, waiting for the watchdog"
T0=$(date +%s)
if expect_root "$A" 240; then pass "reset and back on the old version $(($(date +%s) - T0)) s later, with nothing done to it"; else fail "still on $(root_now) after 240 s"; fi
check_has "firmware started again, so that was a reset" "BdsDxe: starting" "$(serial_since)"
check_hasnt "and the kernel didn't ask for it" "reboot: Restarting" "$(serial_since)"

note "control: the same trial without stop_on_reboot=0. kexec stops the timer, and it stays up"
arm_trial "$B" 0
reboot_box "trial, no stop_on_reboot"
expect_root "zroot/ROOT/$B" 90 && pass "running the trial" || fail "not on the trial"
id=$(boot_id_now)
sleep 200
check "control: no reset in 200 s, so the setting is what carries the timer" "$id" "$(boot_id_now)"
reboot_box "back from the control"
expect_root "$A" 90 && pass "back" || fail "not back"

note "a commit, by hand: what M10's health check will do"
arm_trial "$B"
reboot_box "trial, to commit"
expect_root "zroot/ROOT/$B" 90 && pass "running the trial" || fail "not on the trial"
# The default runlevel first, as M10's health check will wait for it. Committing while fw-seal is still
# waiting for the core lets it seal, as the mark is no longer pending, before the watchdog's restart
# loads the driver, and then nothing feeds the timer. That fits the run on the wired image, whose core
# takes longer to start, where no timer was bound after the commit; the control above reads it.
wait_settled
check "control: sealing still waits, before the commit" 0 "$(box cat /proc/sys/kernel/modules_disabled)"
box "zpool set bootfs=zroot/ROOT/$B zroot; zfs set org.flintwall:trial=committed zroot/ROOT/$B; zpool sync zroot; rc-service fw-watchdog restart; sysctl -q kernel.modules_disabled=1"
# At least one: the VM has two, as the normal boot above reads, and the box no fewer than one.
timers=$(box 'ls /sys/class/watchdog | wc -l')
[ "${timers:-0}" -ge 1 ] && pass "a timer is bound after the commit: $timers" || fail "no timer is bound after the commit"
check "the feeders started after the commit" "$(box 'ls /sys/class/watchdog | wc -l')" "$(box 'pidof watchdog | wc -w')"
id=$(boot_id_now)
sleep 150
check "the feeder holds it: no reset" "$id" "$(boot_id_now)"
reboot_box "after commit"
expect_root "zroot/ROOT/$B" 90 && pass "stays on the new version through a plain reboot" || fail "went back after a commit"
wait_settled
check "and that's a normal boot now: sealed" 1 "$(box cat /proc/sys/kernel/modules_disabled)"
check "fed" "$(box 'ls /sys/class/watchdog | wc -l')" "$(box 'pidof watchdog | wc -w')"

note "back to the original, to leave things as they were"
box "zpool set bootfs=$A zroot"
reboot_box "back to the original"
expect_root "$A" 90 && pass "back on the original" || fail "not back"
disarm_trial "$B"
drop_be "$B"
check "only the original is left" "$A" "$(box 'zfs list -H -o name -d 1 zroot/ROOT | tail -n +2')"
results

#!/bin/sh
# Proving a real board, one phase at a time, with its old system as the way back until the very last
# step. The same script rehearses in a VM first (tests/09-rehearsal.sh).
#
#   TARGET=root@<address> INSTALLER=<installer.efi> OUT=<private dir> sh phase.sh <phase>
#
# The phases that write an answer also need ADMIN_PASSWORD_HASH, the password's argon2id hash, as an
# install always sets a password (A-131), and it becomes admin's (A-460). fw-platform hash-password
# makes it from the password on standard input, and runs anywhere Go builds it. Keep the password
# itself outside the repo. From M6, a Flintwall system has no root login until it's turned on, through
# the first user's CLI (A-300): the first user, admin, has the answer's keys, which are the old
# system's root keys, and root's key is this harness's own, made in OUT. ADMIN_PASSWORD, if set, is
# given to admin then as well, for a system installed before A-460, whose admin has no password.
#
# Nothing about the box is in this repo. Its address, keys and so on are read from the box itself,
# and anything written down goes in OUT, which belongs outside the repo. So the output here is meant
# to be read by the person running it, and only a summary reaches the repo.
#
# Phases, in order. Each except the last two leaves the old system as what the firmware boots:
#
#   prepare      tools on the old system, and the installer on its ESP
#   wd-firmware  with no driver and nothing feeding, does the firmware arm a timer by itself?
#   wd-reset     a real watchdog reset, from the old system: no hang, so no risk. WD_ID picks one
#   dry-run      the installer, once, by BootNext: what it sees of the hardware, then back. It
#                waits for HOLD seconds with the kernel feeding, as a wizard would
#   beside       the installer writes a pool beside the old system, on a spare partition
#   trial        ZFSBootMenu's trial EFI: watchdog armed, kexec, the OS. It resets back by itself
#   normal       ZFSBootMenu's normal EFI, into the OS, for the tests. A plain reboot goes back
#   record       records a timer (WD_DRIVER), then boots again: exactly one driver loads
#   menu-wait    a boot menu timeout longer than any firmware timer, with the kernel feeding
#   install      WIPES THE DISK, by the installer, unattended
#   after        on the new system: a trial boot that falls back to the installed version, twice
#   cpu-trial    /system/cpu through the real core on a trial build, then the same trial again after a reboot.
#                ROOTFS names the tar
#   new-build    on a Flintwall system: a new build's root as a trial, its checks, and back by itself.
#                ROOTFS names the tar. Run this before install, so a mistake reverts with no one there
#
# The disk is named by its serial, read from the box, as a kernel name is a guess (A-100). On a box
# already running Flintwall, set ESP_DIR to somewhere writable, such as /run/esp, as its root is read-only.
#
# On a failure, a phase says so and exits 1. Stop then, and look.
set -u
# Git Bash on Windows rewrites an argument starting with / into a Windows path, so
# box /usr/libexec/flintwall/core-state ran "C:/Program Files/Git/usr/...". It changes nothing elsewhere.
export MSYS_NO_PATHCONV=1
: "${TARGET:?set TARGET to root@address}"
: "${OUT:?set OUT to a directory outside the repo}"
PHASE=${1:?name a phase}
SSH_BIN=${SSH_BIN:-ssh}
KEYGEN=${KEYGEN:-ssh-keygen}
mkdir -p "$OUT"
ROOT_KEY=${ROOT_KEY:-$OUT/root-key}
[ -s "$ROOT_KEY" ] || $KEYGEN -q -t ed25519 -N '' -C test-harness -f "$ROOT_KEY"
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 ${JUMP:+-o ProxyJump=$JUMP} -i $ROOT_KEY"
# Naming a key leaves ssh's usual ones out, so they're named too: the old system's root and the first
# user log in with them. An agent's keys are offered as well.
for k in ${USER_KEY:-} "$HOME/.ssh/id_ed25519" "$HOME/.ssh/id_ecdsa" "$HOME/.ssh/id_rsa"; do
	# On Windows, its own ssh.exe reads a path as Windows spells it.
	if [ -f "$k" ] && command -v cygpath >/dev/null 2>&1; then k=$(cygpath -m "$k"); fi
	if [ -f "$k" ]; then SSH_OPTS="$SSH_OPTS -i $k"; fi
done
# shellcheck disable=SC2086
box() { $SSH_BIN $SSH_OPTS "$TARGET" "$@"; }
# shellcheck disable=SC2086
admin() { $SSH_BIN $SSH_OPTS "admin@${TARGET#*@}" "$@"; }

ESP_DEV=${ESP_DEV:-/dev/sda1}
ESP_DISK=${ESP_DISK:-/dev/sda}
ESP_PART=${ESP_PART:-1}
SPARE=${SPARE:-/dev/sda2}
ESP_DIR=${ESP_DIR:-/boot/efi}
PRIMARY=${PRIMARY:-display}
FAILED=0
pass() { echo "PASS: $*"; }
fail() {
	echo "FAIL: $*"
	FAILED=1
}
note() { echo "--- $(date +%H:%M:%S) $*"; }
check() {
	if [ "$2" = "$3" ]; then pass "$1: $3"; else fail "$1: got '$3', expected '$2'"; fi
}
check_has() {
	case "$3" in
	*"$2"*) pass "$1" ;;
	*) fail "$1: '$2' isn't in what came back" ;;
	esac
}
check_hasnt() {
	case "$3" in
	*"$2"*) fail "$1: '$2' is in what came back" ;;
	*) pass "$1" ;;
	esac
}
results() {
	if [ "$FAILED" -eq 0 ]; then echo "RESULT: all passed"; else echo "RESULT: FAILED"; fi
	exit "$FAILED"
}

boot_id() { box 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null; }
# Waits for the default runlevel to finish, on a Flintwall system: the core, sealing and the logins.
settled() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 90 ]; do
		box 'test -e /run/openrc/started/fw-consoles' 2>/dev/null && return 0
		sleep 1
	done
	fail "the default runlevel didn't finish in 90 s"
}
is_old_os() { box 'test ! -e /etc/flintwall/platform.conf' 2>/dev/null; }
# Waits for a different boot than $1. Prints the seconds it took.
wait_new_boot() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		id=$(boot_id)
		if [ -n "$id" ] && [ "$id" != "$1" ]; then
			echo $(($(date +%s) - _t))
			return 0
		fi
		sleep 2
	done
	return 1
}
# Waits until this has been up on the same boot for $2 seconds, or a new boot comes.
held_for() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		id=$(boot_id)
		if [ -n "$id" ] && [ "$id" != "$1" ]; then
			return 1
		fi
		sleep 5
	done
	return 0
}

# The disk's serial, from the kernel, as the installer will read it. It stays out of anything but the
# answer file on the box itself, so it never reaches a log here.
disk_token() {
	s=$(box "tail -c +5 /sys/block/${ESP_DISK##*/}/device/vpd_pg80 2>/dev/null | tr -d ' \\0'")
	[ -n "$s" ] || {
		fail "$ESP_DISK reports no serial. Nothing else on this box can be named safely, so stop here and look"
		results
	}
	echo "serial:$s"
}
# Somewhere to reach the ESP from, whichever system this is.
# On a running Flintwall system the mount takes the boot partitions' lock (A-1702), as the product's own commands do:
# the core's periodic check mounts the ESP too, and a mount made meanwhile fails busy, which left the installer's
# files on the memory-backed directory instead of the ESP (the run then rebooted into the old system). A mount that
# did not happen is a failure, never a pass.
esp_mounted() {
	box "mkdir -p $ESP_DIR; mountpoint -q $ESP_DIR && exit 0
		L=; [ -d /run/flintwall ] && L='flock /run/flintwall/esp.lock'
		for i in 1 2 3 4 5 6 7 8; do \$L mount -t vfat $ESP_DEV $ESP_DIR && exit 0; sleep 2; done
		mountpoint -q $ESP_DIR"
}

# Writes an answer file on the old system's ESP. Everything comes from the box itself, so nothing
# about it needs to be outside it.
write_answer() {
	: "${ADMIN_PASSWORD_HASH:?set ADMIN_PASSWORD_HASH to the password's argon2id hash, from fw-platform hash-password: an install always sets a password (A-131), and it is admin's (A-460)}"
	esp_mounted
	# On stdin, as a remote shell would expand the dollar signs in it
	printf '%s\n' "$ADMIN_PASSWORD_HASH" | box 'umask 077; cat >/tmp/fw-admin-hash'
	box "set -e
		mkdir -p $ESP_DIR/flintwall
		dev=\$(ip route show default | sed -n 's/.* dev \\([^ ]*\\).*/\\1/p' | head -1)
		[ -n \"\$dev\" ] || dev=\$(ip -o -4 addr show scope global | awk '{ print \$2 }' | head -1)
		mac=\$(cat /sys/class/net/\$dev/address)
		addr=\$(ip -4 -o addr show dev \$dev scope global | awk '{ print \$4 }' | head -1)
		gw=\$(ip route show default | sed -n 's/^default via \\([^ ]*\\).*/\\1/p' | head -1)
		dns=\$(sed -n 's/^nameserver //p' /etc/resolv.conf | tr '\\n' ' ')
		{
			echo answer-version=1
			echo on-failure=reboot
			echo action=$1
			$2
			echo hostname=flintwall
			echo serial=ttyS0,115200n8
			echo display=yes
			echo primary=$PRIMARY
			echo mgmt-port=mac:\$mac
			echo mgmt-ipv4=\$addr
			echo mgmt-gateway4=\$gw
			echo dns=\$dns
			cat /root/.ssh/authorized_keys /config/auth/authorized_keys 2>/dev/null | grep -E '^(ssh-|ecdsa-)' | sort -u | sed 's/^/admin-ssh-key=/'
			sed 's/^/admin-password-hash=/' /tmp/fw-admin-hash
			echo installer-ssh=yes
			echo installer-watchdog=${INSTALLER_WD:-no}
			echo hold-seconds=${HOLD:-900}
		} >$ESP_DIR/flintwall/answer.conf
		rm -f /tmp/fw-admin-hash
		sync"
}

# The installer's boot entry and any answer file exist only for the boot that uses them. Some firmware
# lists every entry among its own priorities, whatever BootOrder says, so an entry left lying about
# can be reached by accident.
arm_installer() {
	box "efibootmgr -q -C -d $ESP_DISK -p $ESP_PART -L 'Flintwall installer' -l '\\EFI\\FW\\INSTALL.EFI'; efibootmgr -q -n \$(efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} Flintwall installer\\t.*/\\1/p'); sync"
	box efibootmgr | grep -E '^Boot(Next|Order)'
}
disarm_installer() {
	esp_mounted
	box "for n in \$(efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} Flintwall installer\\t.*/\\1/p'); do efibootmgr -q -B -b \$n; done; rm -f $ESP_DIR/flintwall/answer.conf; sync"
	case "$(box efibootmgr)" in
	*"Flintwall installer"*) fail "the installer's entry is still there" ;;
	*) pass "the installer's entry is gone again" ;;
	esac
	if box "test -e $ESP_DIR/flintwall/answer.conf"; then fail "an answer file is still on the ESP"; else pass "no answer file is left on the ESP"; fi
}

entry_for() { box "efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} $1\\t.*/\\1/p'"; }

# Where this harness reaches the box from, as the box sees it: what root's key is allowed from. Read
# while root logs in, and kept in OUT for the boots after.
harness_from() {
	f=$(box 'echo ${SSH_CONNECTION%% *}' 2>/dev/null)
	[ -n "$f" ] && echo "$f" >"$OUT/harness-from"
	cat "$OUT/harness-from" 2>/dev/null
}
# A-300's harness procedure on a Flintwall system from M6: admin's CLI, by the installer's key, turns
# root's login on with this harness's own key. Waits up to $1 s for the CLI. One script, so /confirm
# comes from the session that made the commit.
root_on() {
	_ro=$(date +%s)
	until admin '/system/identity get name' >/dev/null 2>&1; do
		if [ $(($(date +%s) - _ro)) -ge "${1:-120}" ]; then
			fail "admin's CLI didn't answer in ${1:-120} s, so root's login can't be turned on"
			return 1
		fi
		sleep 3
	done
	if [ "$(admin '/system/service/ssh get root-login' 2>/dev/null)" != key ]; then
		from=$(cat "$OUT/harness-from" 2>/dev/null)
		[ -n "$from" ] || {
			fail "no address recorded for root's key to be allowed from"
			return 1
		}
		{
			echo "/system/user/root-key add key=\"$(cut -d' ' -f1,2 "$ROOT_KEY.pub")\" allowed-from=$from comment=test-harness"
			[ -z "${ADMIN_PASSWORD:-}" ] || printf '/system/user set admin password="%s"\n' "$ADMIN_PASSWORD"
			echo "/system/service/ssh set root-login=key"
			echo '/commit confirm=5m message="test harness: root login (A-300)"'
			echo /confirm
		} | admin >"$OUT/root-on.log" 2>&1 || {
			fail "turning root's login on: $(tail -2 "$OUT/root-on.log" | tr '\n' ' ' | cut -c1-200)"
			return 1
		}
	fi
	for w in 2 10 20; do
		sleep "$w"
		box true 2>/dev/null && return 0
	done
	fail "root's login is on, and root's key doesn't log in"
	return 1
}

case "$PHASE" in
prepare)
	note "tools on the old system, and the installer on its ESP"
	: "${INSTALLER:?set INSTALLER to the installer EFI file}"
	box 'command -v efibootmgr >/dev/null || apk add -q efibootmgr'
	box 'efibootmgr' | grep -E '^Boot(Current|Order|Next)'
	esp_mounted
	box "mkdir -p $ESP_DIR/EFI/FW"
	size=$(wc -c <"$INSTALLER")
	box "cat >$ESP_DIR/EFI/FW/INSTALL.EFI" <"$INSTALLER"
	check "the installer's copy on the ESP" "$size" "$(box "wc -c <$ESP_DIR/EFI/FW/INSTALL.EFI" | tr -d ' ')"
	check "its hash" "$(sha256sum "$INSTALLER" | cut -d' ' -f1)" "$(box "sha256sum $ESP_DIR/EFI/FW/INSTALL.EFI" | cut -d' ' -f1)"
	box "sync; df -k $ESP_DIR | tail -1"
	results
	;;
wd-firmware)
	# Does the firmware itself arm a timer? With no driver and nothing feeding it, a reset would mean
	# the OS has to feed it from very early on, or a normal boot resets.
	note "no watchdog driver, nothing feeding, for ${WD_WATCH:-600} s"
	box 'rmmod iTCO_wdt it87_wdt i6300esb 2>/dev/null; pidof watchdog; lsmod | grep -E "wdt|i6300" | cut -d" " -f1; ls /sys/class/watchdog/ 2>/dev/null; true'
	before=$(boot_id)
	t0=$(date +%s)
	if held_for "$before" "${WD_WATCH:-600}"; then
		pass "no reset in ${WD_WATCH:-600} s: the firmware doesn't arm a timer by itself"
	else
		fail "the box reset by itself after about $(($(date +%s) - t0)) s, with no driver loaded"
	fi
	results
	;;
wd-reset)
	note "a real watchdog reset, from the old system: open the device, write, close without the magic"
	# WD_ID picks one by name, if a board has several, such as iTCO or IT87.
	box 'modprobe -a lpc_ich i2c_i801 iTCO_wdt i6300esb it87_wdt 2>/dev/null; true'
	WD=$(box "for w in /sys/class/watchdog/*; do grep -q '${WD_ID:-.}' \$w/identity && echo \${w##*/} && break; done")
	[ -n "$WD" ] || {
		fail "no watchdog here matching ${WD_ID:-anything}"
		results
	}
	box "ls /sys/class/watchdog/; dmesg | grep -iE 'it87|iTCO' | cut -c1-100; cat /sys/class/watchdog/$WD/identity /sys/class/watchdog/$WD/timeout /sys/class/watchdog/$WD/state; cat /sys/class/watchdog/$WD/bootstatus"
	box 'dmesg | grep -iE "it87" | cut -c1-110'
	# The TCO counter's registers, read directly: it counts down from its reload value, if it counts.
	tco='for i in 1 2 3; do dd if=/dev/port bs=1 skip=$((0x400)) count=2 2>/dev/null | od -An -tx1 | tr -d " \n"; echo; sleep 2; done'
	before=$(boot_id)
	t0=$(date +%s)
	box "printf x >/dev/$WD"
	note "armed. Nothing feeds it, and nothing else is asked to reboot"
	sleep 5
	if [ "$(boot_id)" != "$before" ]; then fail "the box reset too soon to be the timer"; fi
	box "cat /sys/class/watchdog/$WD/state"
	case "${WD_ID:-}" in iTCO) echo "TCO_RLD, three reads 2 s apart:"; box "$tco" ;; esac
	if took=$(wait_new_boot "$before" 300); then
		back=$(($(date +%s) - t0))
		up=$(box "cut -d' ' -f1 /proc/uptime | cut -d. -f1")
		pass "the board reset by itself, and came back $back s after arming, $up s into the new boot: so it reset about $((back - up)) s after arming, less firmware time"
	else
		fail "still the same boot after 300 s: the watchdog doesn't reset this board"
	fi
	box 'uptime; dmesg | grep -iE "iTCO|it87|watchdog" | head -8' | cut -c1-120
	is_old_os && pass "back on the old system" || fail "not on the old system"
	results
	;;
dry-run)
	note "the installer, once, by BootNext. It changes no disk, and reboots to the old system"
	write_answer dry-run "echo disks=$(disk_token)"
	arm_installer
	entry=$(entry_for 'Flintwall installer')
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || {
		fail "no answer from the installer in 300 s. If it hung and the watchdog didn't reset it, it needs a power cycle, which goes back to the old system"
		results
	}
	if is_old_os; then
		fail "the old system came back, so the firmware didn't honour BootNext, or the installer rebooted early"
		box 'efibootmgr' | grep -E '^Boot(Next|Current)'
		results
	fi
	pass "the installer is up, and answers SSH on the same address, with the same key"
	check "firmware honoured BootNext: BootCurrent" "$entry" "$(box efibootmgr | sed -n 's/^BootCurrent: //p')"
	check "and cleared it" "" "$(box efibootmgr | grep '^BootNext')"
	box 'sed -n "/dry run/p;/preflight/p;/FAILED/p" /run/flintwall/install.log'
	box 'uname -r; grep -m1 microcode /proc/cpuinfo; lsmod | grep -E "^(igb|ahci|nvme|i2c_i801|lpc_ich|iTCO_wdt|iTCO_vendor_support|intel_pmc_bxt|zfs|sd_mod|xhci_pci|usbhid|tpm) " | cut -d" " -f1 | tr "\n" " "; echo; ip -br link; cat /sys/class/watchdog/watchdog0/identity /sys/class/watchdog/watchdog0/state; pidof watchdog >/dev/null && echo feeder-running; dmesg | grep -iE "microcode|iTCO|igb.*Intel|igb 0000:01" | head -8; cat /proc/consoles; zpool list 2>&1 | head -2; sgdisk -p /dev/sda | sed -n "/Number/,\$p"' | sed -E 's/([0-9a-f]{2}:){5}[0-9a-f]{2}/<mac>/g' | cut -c1-110
	# A wizard's wait: no driver opened, and only the kernel feeding a timer the firmware left running.
	id=$(boot_id)
	if held_for "$id" "${DRY_HOLD:-0}"; then pass "no reset in ${DRY_HOLD:-0} s at the installer"; else fail "the installer was reset while it waited"; fi
	before=$(boot_id)
	box 'touch /run/flintwall/dry-run-finish'
	wait_new_boot "$before" 300 >/dev/null || fail "no answer after the dry run"
	# Off the installer, which has no /config, on whatever was there: an old system, or Flintwall itself.
	box 'test ! -e /etc/flintwall/platform.conf || mountpoint -q /config' && pass "back on the system that was there, with no action from outside" || fail "not back on the system that was there"
	disarm_installer
	results
	;;
beside)
	note "the installer writes a pool beside the old system, on the spare partition"
	box "blkid $SPARE" | sed 's/UUID="[^"]*"//g'
	box "swapoff $SPARE 2>/dev/null; true"
	was_current=$(box efibootmgr | sed -n 's/^BootCurrent: //p')
	# From an earlier run of this phase, which would make two of each
	box "for n in \$(efibootmgr | sed -n 's/^Boot\([0-9A-F]\{4\}\)\*\{0,1\} Flintwall beside.*/\1/p'); do efibootmgr -q -B -b \$n; done"
	# By serial, with the partition's number, as a kernel name is a guess there too (A-100)
	tok=$(disk_token) || {
		echo "$tok"
		exit 1
	}
	write_answer beside "echo beside-pool=$tok:${SPARE##*[!0-9]}; echo beside-esp=$tok:$ESP_PART; echo on-success=reboot"
	arm_installer
	before=$(boot_id)
	box reboot
	# It's quick, and SSH may catch it either way. What counts is the old system back, with the entries.
	sleep 20
	_t=$(date +%s)
	back=0
	while [ $(($(date +%s) - _t)) -lt 400 ]; do
		id=$(boot_id)
		if [ -n "$id" ] && [ "$id" != "$before" ] && is_old_os; then
			back=1
			break
		fi
		sleep 3
	done
	[ "$back" = 1 ] && pass "back on the old system" || {
		fail "the old system didn't come back in 400 s"
		results
	}
	box 'efibootmgr' | grep -E '^Boot(Current|Order|Next)|Flintwall' | cut -c1-90
	check_has "the entries are there" "Flintwall beside trial" "$(box efibootmgr)"
	disarm_installer
	check "the firmware still boots the old system by the same entry" "$was_current" "$(box efibootmgr | sed -n 's/^BootCurrent: //p')"
	box "ls -l $ESP_DIR/EFI/ZBM; df -k $ESP_DIR | tail -1; blkid $SPARE" | sed 's/UUID="[^"]*"//g; s/UUID_SUB="[^"]*"//g'
	results
	;;
trial)
	note "the trial EFI: watchdog armed in ZFSBootMenu, through kexec, and nothing feeds it"
	entry=$(entry_for 'Flintwall beside trial')
	box "efibootmgr -q -n $entry; sync"
	before=$(boot_id)
	# root's key is allowed from where this harness is, as the old system's root sees it.
	harness_from >/dev/null
	t0=$(date +%s)
	box reboot
	# This is the beside system's first boot, where from M6 root has no login: admin answers first, and
	# turns root's on (A-300), all inside the timer's two minutes. Root isn't polled meanwhile, as each
	# refusal adds to sshd's penalty for this source, but now and then, to see the old system come back.
	sleep 20
	_t=$(date +%s)
	up=0
	n=0
	while [ $(($(date +%s) - _t)) -lt 300 ]; do
		if admin '/system/identity get name' >/dev/null 2>&1; then
			root_on 60 || results
			up=1
			break
		fi
		n=$((n + 1))
		if [ $((n % 5)) = 0 ] && is_old_os; then
			fail "the old system came back: firmware skipped the trial EFI, or ZFSBootMenu or the OS failed"
			box 'efibootmgr' | grep -E '^Boot(Next|Current)'
			results
		fi
		sleep 3
	done
	[ "$up" = 1 ] || {
		fail "no answer in 300 s. The watchdog would have reset it by now, so something else is wrong, and it needs a power cycle, which goes back"
		results
	}
	if is_old_os; then
		fail "the old system came back: firmware skipped the trial EFI, or ZFSBootMenu or the OS failed"
		box 'efibootmgr' | grep -E '^Boot(Next|Current)'
		results
	fi
	# Root's login, committed on this boot, is what the later phases' boots of this system log in with.
	box sync
	up=$(($(date +%s) - t0))
	pass "the OS is up by way of the trial, $up s after the reboot: SSH on the same address, admin with the same key, root with this harness's"
	be=$(box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts")
	check "BootCurrent is the trial's entry" "$entry" "$(box efibootmgr | sed -n 's/^BootCurrent: //p')"
	echo "root: $be, read-only: $(box "zfs get -H -o value,source readonly $be" | tr '\t' ' ')"
	check "the mark is pending" pending "$(box "zfs get -H -o value org.flintwall:trial $be")"
	check "no driver is loaded in the OS" 0 "$(box "grep -cE '^iTCO_wdt ' /proc/modules")"
	check "nothing feeds it" 0 "$(box 'pidof watchdog | wc -w')"
	box 'grep -m1 microcode /proc/cpuinfo; dmesg | grep -iE "microcode" | head -4; lsmod | cut -d" " -f1 | grep -E "^(igb|ahci|nvme)$" | tr "\n" " "; echo; uptime' | cut -c1-110
	mid=$(boot_id)
	note "waiting for the timer. Nothing is being asked to reboot"
	last_up=0
	reset_seen=0
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 300 ]; do
		id=$(boot_id)
		if [ -n "$id" ] && [ "$id" != "$mid" ]; then
			reset_seen=1
			break
		fi
		[ -z "$id" ] || last_up=$(box "cut -d. -f1 /proc/uptime" 2>/dev/null || echo "$last_up")
		sleep 2
	done
	if [ "$reset_seen" = 1 ]; then
		pass "the board reset by itself: the watchdog survives kexec, $(($(date +%s) - t0)) s after the reboot, with the OS up for $last_up s of it"
		# The firmware's own length gave at most about 57 s of kernel uptime. This one was set to 120 s.
		if [ "$last_up" -gt "${MIN_OS_UP:-65}" ]; then pass "so it ran to the length asked for, not the firmware's"; else fail "the OS was only up $last_up s: that looks like the firmware's length, not the trial's"; fi
	else
		fail "still up after 300 s: the timer didn't survive kexec, or never ran"
	fi
	is_old_os && pass "back on the old system, by itself" || fail "not on the old system"
	results
	;;
normal)
	note "ZFSBootMenu's normal EFI, into the OS. No timer on it: the trial phase proved this path first"
	entry=$(entry_for 'Flintwall beside')
	box "efibootmgr -q -n $entry; sync"
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || {
		fail "no answer in 300 s, and it needs a power cycle, which goes back"
		results
	}
	if is_old_os; then
		fail "the old system came back"
		results
	fi
	pass "the OS is up, on a normal boot"
	be=$(box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts")
	# Still marked pending from the trial phase, which fw-watchdog would obey. Now it's a normal boot.
	check "root is read-only" ro "$(box "awk '\$2 == \"/\" { print \$4 }' /proc/mounts" | cut -d, -f1)"
	# The boot's default runlevel first, or sealing could run between the mark going and the driver loading.
	settled
	box "zfs inherit org.flintwall:trial $be; rc-service fw-watchdog restart; rc-service fw-seal restart" 2>&1 | tail -2
	check_has "the board's own watchdog driver" "${WD_IDENTITY:-IT87}" "$(box 'cat /sys/class/watchdog/*/identity')"
	check "each timer fed" "$(box 'ls /sys/class/watchdog | wc -l')" "$(box 'pidof watchdog | wc -w')"
	box "dmesg | grep -iE 'Left running|it87_wdt|iTCO_wdt' | cut -c1-100"
	check "sealed" 1 "$(box cat /proc/sys/kernel/modules_disabled)"
	box 'cat /proc/cmdline | sed "s/root=[^ ]*//"; grep -m1 microcode /proc/cpuinfo; dmesg | grep -E "microcode" | head -5; lsmod | cut -d" " -f1 | sort | tr "\n" " " | cut -c1-900; echo; dmesg | grep -iE "flintwall|error|fail|taint" | grep -v "module license\|out-of-tree" | head -20; cat /var/log/flintwall-boot.log | tail -8; zfs get -H -o property,value used,logicalreferenced zroot/ROOT/fw-1.0.0; ps -o comm= 2>/dev/null | sort -u | tr "\n" " " | cut -c1-200; echo; ss -ltn | tail -n +2 | cut -c1-60; cat /proc/consoles; stty -F /dev/ttyS0 speed; cat /dev/vcs1 | tr -s " " | tail -c 300; echo; free -m | sed -n 2p; dmesg | grep -i "igb" | sed -E "s/([0-9a-f]{2}:){5}[0-9a-f]{2}/<mac>/g" | head -3; ethtool eth0 2>/dev/null | grep -E "Speed|Link detected"; cat /sys/class/hwmon/*/name | sort -u | tr "\n" " "; echo; sed -n "s/.*/&/p" /sys/module/module/parameters/sig_enforce' | sed -E 's/([0-9]{1,3}\.){3}[0-9]{1,3}/<ip>/g' | cut -c1-160
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || fail "no answer after a plain reboot"
	is_old_os && pass "a plain reboot goes back to the old system" || fail "not on the old system"
	results
	;;
record)
	# A box's record, with the driver that a real reset proved. Then the next boot loads only that.
	: "${WD_DRIVER:?set WD_DRIVER to the driver to record}"
	entry=$(entry_for 'Flintwall beside')
	box "efibootmgr -q -n $entry; sync"
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || {
		fail "no answer in 300 s"
		results
	}
	if is_old_os; then
		fail "the old system came back"
		results
	fi
	# Its failure is a failure (A-5581): it writes the boot menus too, and on a full ESP it said so while the phase went on.
	if box "fw-platform watchdog-record $WD_DRIVER" >"$OUT/record.log" 2>&1; then tail -1 "$OUT/record.log"; else
		fail "recording the watchdog failed: $(tail -2 "$OUT/record.log" | tr '\n' ' ' | cut -c1-200)"
		results
	fi
	box 'efibootmgr -q -n '"$entry"'; sync'
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || {
		fail "no answer in 300 s after recording"
		results
	}
	check "exactly the recorded driver is loaded" "$WD_DRIVER" "$(box 'for m in i6300esb iTCO_wdt sp5100_tco wdat_wdt it87_wdt w83627hf_wdt f71808e_wdt ipmi_watchdog; do grep -q "^$m " /proc/modules && echo $m; done | tr "\n" " " | sed "s/ $//"')"
	check "one timer" 1 "$(box 'ls /sys/class/watchdog | wc -l')"
	check "one feeder" 1 "$(box 'pidof watchdog | wc -w')"
	box "dmesg | grep -iE 'flintwall|Left running' | cut -c1-100; cut -d' ' -f1 /proc/uptime"
	id=$(boot_id)
	if held_for "$id" "${WD_HOLD:-180}"; then pass "fed: no reset in ${WD_HOLD:-180} s on a recorded boot"; else fail "reset on a recorded boot"; fi
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || fail "no answer after a plain reboot"
	is_old_os && pass "a plain reboot goes back to the old system" || fail "not on the old system"
	results
	;;
menu-wait)
	# No console here, so a long countdown stands in for an operator at the menu: the same stage, with
	# no driver opened and only the kernel feeding. A reset there comes back on the old system.
	WAIT=${MENU_WAIT:-300}
	entry=$(entry_for 'Flintwall beside')
	box "efibootmgr -q -n $entry; sync"
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || {
		fail "no answer in 300 s"
		results
	}
	# The countdown must be on the menu, or the boot below proves nothing (A-5581). On a Flintwall system the boot menu
	# is the config's: the core reads the menus back and writes /system/console's values over anything else (A-2430), so
	# a countdown set by hand with fw-platform was put back to 5 s at once, and the boot below went through a 5 s menu
	# while this phase called it the long one. A hand rewrite also failed unseen when the ESP was full. So the countdown
	# is set as an operator sets it, by the first user's CLI, and read back from the menu itself before the reboot.
	menu_timeout() { box 'fw-platform console-show' 2>/dev/null | grep -o '"file":"EFI/ZBM/ZFSBOOTMENU.EFI","timeout":-*[0-9]*' | sed 's/.*://' | sort -u | tr '\n' ' ' | sed 's/ $//'; }
	esp_room() { box "d=/run/esp-look; mkdir -p \$d; mount -o ro -t vfat $ESP_DEV \$d && { df -k \$d | tail -1; ls -l \$d/EFI/ZBM \$d/EFI/FW \$d/EFI/BOOT 2>/dev/null | grep -i '\.efi'; umount \$d; }" 2>&1 | tr -s ' ' | tr '\n' ';' | cut -c1-400; }
	# menu_set <seconds>: commits the countdown through admin, and waits up to 90 s for the core to write it.
	menu_set() {
		_ms=$(date +%s)
		until admin '/system/identity get name' >/dev/null 2>&1; do
			[ $(($(date +%s) - _ms)) -lt 120 ] || {
				fail "admin's CLI didn't answer in 120 s, so the boot menu's countdown can't be set"
				return 1
			}
			sleep 3
		done
		{
			echo "/system/console set boot-menu-timeout=$1"
			echo "/commit confirm=5m message=\"test harness: boot menu countdown $1 s\""
			echo /confirm
		} | admin >"$OUT/menu-wait.log" 2>&1 || {
			fail "committing a $1 s countdown: $(tail -2 "$OUT/menu-wait.log" | tr '\n' ' ' | cut -c1-200)"
			return 1
		}
		_ms=$(date +%s)
		while [ $(($(date +%s) - _ms)) -lt 90 ]; do
			[ "$(menu_timeout)" = "$1" ] && {
				pass "the boot menu holds the $1 s countdown, $(($(date +%s) - _ms)) s after the commit"
				return 0
			}
			sleep 3
		done
		fail "the boot menu's countdown is '$(menu_timeout)', not $1, 90 s after the commit. The ESP's room (KiB): $(esp_room). The core says: $(box 'flint status /system/health' 2>&1 | grep -iE 'console|menu|space' | head -3 | tr '\n' ' ' | cut -c1-200)"
		return 1
	}
	menu_set "$WAIT" || results
	box "efibootmgr -q -n $entry; sync"
	before=$(boot_id)
	t0=$(date +%s)
	box reboot
	if wait_new_boot "$before" $((WAIT + 300)) >/dev/null; then
		took=$(($(date +%s) - t0))
		if is_old_os; then
			fail "the old system came back after $took s, so the menu was reset, not fed"
			results
		fi
		pass "through a $WAIT s countdown with no reset: up after $took s"
		# Nothing answers before the countdown is over, so an answer sooner means the menu did not wait.
		[ "$took" -ge "$WAIT" ] && pass "and the menu waited: $took s is not less than $WAIT" || fail "up after $took s, before a $WAIT s countdown could end: the menu did not wait"
	else
		fail "no answer in $((WAIT + 300)) s"
		results
	fi
	menu_set 5 || results
	before=$(boot_id)
	box reboot
	wait_new_boot "$before" 300 >/dev/null || fail "no answer after a plain reboot"
	is_old_os && pass "a plain reboot goes back to the old system" || fail "not on the old system"
	results
	;;
install)
	note "THE WIPE. The installer takes the whole disk, unattended. There's no old system after this"
	INSTALLER_WD=yes write_answer install "echo wipe=yes; echo disks=$(disk_token); echo on-success=reboot"
	box "sed -e 's/=.*\$/=.../' $ESP_DIR/flintwall/answer.conf | sort -u | tr '\n' ' '"
	echo
	arm_installer
	before=$(boot_id)
	# On a box already running Flintwall, the old system looks just like the end of this, but for its pool.
	old_pool=$(box 'zpool get -H -o value guid zroot 2>/dev/null')
	harness_from >/dev/null
	t0=$(date +%s)
	box reboot
	# First answers come from the installer's own SSH, as root by the answer's keys. The end is an OS with our files on
	# it. The first user answering proves nothing: the old system has one too (INT-PHASE-PASS). What is read is the
	# installer's own log while it runs and which system is there when it is over (install-state.sh).
	. "$(dirname "$0")/install-state.sh"
	_t=$(date +%s)
	done_ok=0
	seen=0
	: >"$OUT/installer-log.txt"
	while [ $(($(date +%s) - _t)) -lt 600 ]; do
		line=$(box 'if [ -e /run/flintwall/install.log ]; then echo installer; tail -n 60 /run/flintwall/install.log; else echo "os $(cat /proc/sys/kernel/random/boot_id) $(zpool get -H -o value guid zroot 2>/dev/null) $(test -e /etc/flintwall/platform.conf && mountpoint -q /config && echo conf || echo -)"; fi' 2>"$OUT/state-err")
		denied=0
		grep -q 'Permission denied' "$OUT/state-err" 2>/dev/null && denied=1
		state=$(install_state "$(echo "$line" | head -n 1)" "$before" "$old_pool" "$seen" "$denied")
		case "$state" in
		root-off)
			# A fresh install: root's login is off until the first user turns it on (A-300, A-5580). Turned on
			# here, through admin's CLI, so the next read sees the pool, which says new or old. root_on waits
			# for the CLI, and does not poll root meanwhile.
			note "root's login is refused, as on a fresh install: turning it on through the first user"
			root_on 120 || results
			;;
		installer)
			seen=1
			echo "$line" | tail -n +2 >"$OUT/installer-log.txt"
			;;
		refused)
			fail "the installer did not install: the old system is back (pool $old_pool), $(($(date +%s) - t0)) s after the reboot. The installer's last words:"
			tail -n 12 "$OUT/installer-log.txt" | cut -c1-200
			[ -s "$OUT/installer-log.txt" ] || echo "(none read: the installer's log was not seen while it ran; look at the console)"
			results
			;;
		new)
			if admin '/system/identity get name' >/dev/null 2>&1; then
				pass "the new system's first user answers, $(($(date +%s) - t0)) s after the reboot"
				root_on 60 || results
				done_ok=1
				break
			fi
			;;
		esac
		sleep 3
	done
	if [ "$done_ok" = 1 ]; then
		pass "the new system is up, $(($(date +%s) - t0)) s after the reboot: SSH on the same address, admin with the same key, and root with this harness's"
	else
		fail "no new system in 600 s. Look at the console: $(box "ls /etc/flintwall/platform.conf; mountpoint /config; zpool get -H -o value guid zroot; echo old pool $old_pool" 2>&1 | tr '\n' ' ' | cut -c1-300)"
		results
	fi
	box "awk '\$2 == \"/\" { print \$1, \$4 }' /proc/mounts | cut -c1-60; zpool status zroot | sed -n '/config:/,/errors/p'; zfs list -o name,used,refer,mountpoint; efibootmgr | cut -c1-60" | cut -c1-90
	results
	;;
after)
	# The steps are in trial-lib.sh, and test 08 is the same thing in a VM.
	. "$(dirname "$0")/../trial-lib.sh"
	B=fw-trial-b
	A=$(root_now)
	expect_root() {
		_t=$(date +%s)
		while [ $(($(date +%s) - _t)) -lt "$2" ]; do
			[ "$(root_now 2>/dev/null)" = "$1" ] && return 0
			sleep 2
		done
		return 1
	}
	note "a trial of a clone of this version, by BootNext"
	make_be "$B"
	arm_trial "$B"
	ORDER=$(box efibootmgr | sed -n 's/^BootOrder: //p')
	ENTRY=$(box efibootmgr | sed -n 's/^BootNext: //p')
	check "bootfs stays" "$A" "$(bootfs_now)"
	t0=$(date +%s)
	box reboot
	if expect_root "zroot/ROOT/$B" 180; then pass "on the trial, $(($(date +%s) - t0)) s after the reboot"; else
		fail "not on the trial: $(root_now)"
		results
	fi
	check "BootCurrent" "$ENTRY" "$(box efibootmgr | sed -n 's/^BootCurrent: //p')"
	check "BootNext is cleared" "" "$(box efibootmgr | grep '^BootNext')"
	# Some firmware adds a new entry to BootOrder by itself. What counts is what comes first.
	check "BootOrder still starts the same" "${ORDER%%,*}" "$(box efibootmgr | sed -n 's/^BootOrder: //p' | cut -d, -f1)"
	check "no driver in the OS" 0 "$(box "grep -c '^iTCO_wdt ' /proc/modules")"
	box reboot
	t0=$(date +%s)
	sleep 10
	if expect_root "$A" 180; then pass "a plain reboot goes back, $(($(date +%s) - t0)) s"; else fail "not back: $(root_now)"; fi

	note "the same trial, left alone: the board resets, and comes back on the installed version"
	arm_trial "$B"
	box reboot
	sleep 10
	expect_root "zroot/ROOT/$B" 180 && pass "on the trial" || fail "not on the trial"
	t0=$(date +%s)
	mid=$(boot_id)
	if wait_new_boot "$mid" 300 >/dev/null; then pass "the board reset by itself $(($(date +%s) - t0)) s after SSH came up"; else fail "no reset in 300 s"; fi
	if expect_root "$A" 180; then pass "back on the installed version, by itself"; else fail "not back: $(root_now)"; fi
	check "bootfs never moved" "$A" "$(bootfs_now)"

	note "tidying up"
	disarm_trial "$B"
	drop_be "$B"
	check "one boot environment left" "$A" "$(box 'zfs list -H -o name -d 1 zroot/ROOT | tail -n +2')"
	box 'efibootmgr' | grep -E '^Boot(Order|Current)|Flintwall' | cut -c1-60
	results
	;;
new-build)
	# Nothing here touches the installed system's root or config. The trial is on a clone, the timer
	# resets the board if nothing else does, and the firmware then boots what's installed.
	: "${ROOTFS:?set ROOTFS to the rootfs tar of the new build}"
	. "$(dirname "$0")/../trial-lib.sh"
	B=${NEW_BE:-fw-new-build}
	A=$(root_now)
	commits=$(box 'ls /config/config/commits/ 2>/dev/null | grep -c commit.json')
	size=$(wc -c <"$ROOTFS")
	note "the new build's root, onto the state dataset, then a boot environment"
	box "cat >/var/lib/flintwall/new-build.tar" <"$ROOTFS"
	check "its copy on the box" "$size" "$(box 'wc -c </var/lib/flintwall/new-build.tar' | tr -d ' ')"
	check "its hash" "$(sha256sum "$ROOTFS" | cut -d' ' -f1)" "$(box 'sha256sum /var/lib/flintwall/new-build.tar' | cut -d' ' -f1)"
	make_be_from_tar "$B" /var/lib/flintwall/new-build.tar || {
		fail "couldn't make the boot environment"
		results
	}
	# The trial's config, a clone of what's installed, starts again as a fresh install's would, so its
	# first config, with admin and the installer's keys, is what the new build commits: an older
	# system's config has no user, and from M6 nothing else logs in. Only the clone changes.
	box "set -e; d=\$(mktemp -d); mount -t zfs -o zfsutil zroot/data/config-$B \$d
		rm -rf \$d/config \$d/candidates \$d/managed \$d/identity \$d/secrets \$d/audit \$d/firewall \$d/netdev \$d/bootstrap/first-config.json \$d/bootstrap/management-name
		umount \$d; rmdir \$d" && pass "the trial's config starts as a fresh install's" || fail "couldn't reset the trial's config"
	harness_from >/dev/null
	box 'rm -f /var/lib/flintwall/new-build.tar'
	arm_trial "$B"
	check "bootfs stays" "$A" "$(bootfs_now)"
	mid=$(boot_id)
	t0=$(date +%s)
	box reboot
	_t=$(date +%s)
	on_trial=0
	# The new build's first user answers first: from M6, root logs in only once admin turns it on. Not
	# root's key while waiting, as each refusal adds to sshd's penalty for this source.
	sleep 20
	while [ $(($(date +%s) - _t)) -lt 240 ]; do
		if admin '/system/identity get name' >/dev/null 2>&1; then
			root_on 60 && [ "$(root_now 2>/dev/null)" = "zroot/ROOT/$B" ] && on_trial=1
			break
		fi
		sleep 3
	done
	[ "$on_trial" = 1 ] && pass "on the new build, $(($(date +%s) - t0)) s after the reboot, SSH on the same address, admin with the same key, root with this harness's" || {
		fail "not on the new build after 240 s: $(root_now 2>/dev/null)"
		results
	}
	# All of this is inside the timer's two minutes. A failure here still comes back by itself. The
	# trial's own boot is what the reset is read against, as the timer may run out during the checks.
	trial_id=$(boot_id)
	_t=$(date +%s)
	while [ -n "$(box /usr/libexec/flintwall/core-state 2>/dev/null)" ] && [ $(($(date +%s) - _t)) -lt 40 ]; do sleep 1; done
	check "the core has taken over, and nothing says otherwise" "" "$(box /usr/libexec/flintwall/core-state 2>&1)"
	check "its table, and not the fixed one" "table inet flintwall" "$(box 'nft list tables')"
	check_hasnt "its firewall is on" no-firewall "$(box 'tr "\0" " " </proc/$(pidof flintwalld)/cmdline')"
	check "two revisions running: the first config, then the harness's root login" 2 "$(box 'flint whoami-status' | sed -n 's/.*"running": *\([0-9]*\).*/\1/p')"
	check_has "the first config made the first user" admin "$(box 'flint get /system/user')"
	check_has "from the first config" first-config "$(box 'cat /config/config/commits/00000001.commit.json')"
	check "forwarding off, IPv4" 0 "$(box cat /proc/sys/net/ipv4/ip_forward)"
	check "forwarding off, IPv6" 0 "$(box cat /proc/sys/net/ipv6/conf/all/forwarding)"
	check "only sshd and the web service listen beyond loopback" "*:22 *:443 [::]:22 [::]:443" "$(box "ss -H -ltn | awk '{ print \$4 }' | grep -vE '^(127\\.0\\.0\\.1|\\[::1\\]):' | sort | tr '\n' ' '" | sed 's/ $//; s/0.0.0.0:22/*:22/; s/0.0.0.0:443/*:443/')"
	box "uptime; dmesg | grep -a 'flintwall:' | cut -c1-110 | tail -6; free -m | sed -n 2p; wc -l </proc/modules; nft list tables"
	# The board's Super I/O sensor chip, probed before sealing (A-2721): what the boot says it found, and
	# every hwmon device with the driver it is bound to.
	check_has "the boot says what the sensor probe found" "sensors: " "$(box 'grep -a "sensors: " /var/log/flintwall-boot.log | tail -1')"
	box 'for h in /sys/class/hwmon/hwmon*; do d=$(readlink "$h/device/driver"); echo "hwmon: $(cat "$h/name") (${d##*/}): $(ls "$h" | grep -cE "^(fan|in|temp)[0-9]+_input") inputs"; done'
	note "waiting for the timer. Nothing is being asked to reboot"
	if wait_new_boot "$trial_id" 300 >/dev/null; then pass "the board reset by itself"; else fail "no reset in 300 s"; fi
	_t=$(date +%s)
	back=0
	while [ $(($(date +%s) - _t)) -lt 240 ]; do
		[ "$(root_now 2>/dev/null)" = "$A" ] && {
			back=1
			break
		}
		sleep 2
	done
	[ "$back" = 1 ] && pass "back on what's installed, by itself" || fail "not back: $(root_now 2>/dev/null)"
	check "bootfs never moved" "$A" "$(bootfs_now)"
	check "the trial's config stayed with the trial: the installed one has what it had" "$commits" "$(box 'ls /config/config/commits/ 2>/dev/null | grep -c commit.json')"
	disarm_trial "$B"
	drop_be_from_tar "$B"
	check "one boot environment left" "$A" "$(box 'zfs list -H -o name -d 1 zroot/ROOT | tail -n +2')"
	results
	;;
cpu-trial)
	# /system/cpu on real hardware, through the real core (T-CPU-6). A new build is a trial, as new-build
	# does, and the installed system and its config are never touched. In the trial: with nothing configured
	# the kernel's policy is what the installed system holds; a refused setting is refused and writes
	# nothing; a valid one is applied to every core and read back; a value changed behind the core's back
	# raises an alarm. The board then resets by itself, the same trial is armed again, and the config the
	# first boot committed must be applied by the first reconcile of the second boot (the reboot check).
	: "${ROOTFS:?set ROOTFS to the rootfs tar of the new build}"
	. "$(dirname "$0")/../trial-lib.sh"
	B=${NEW_BE:-fw-cpu-trial}
	A=$(root_now)
	kern='for n in 0 1 2 3; do d=/sys/devices/system/cpu/cpu$n/cpufreq; echo "cpu$n $(cat $d/scaling_governor) $(cat $d/scaling_min_freq) $(cat $d/scaling_max_freq) $(cat $d/energy_performance_preference)"; done'
	installed=$(box "$kern")
	hwmax=$(box 'cat /sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq')
	want_pinned=$(printf 'cpu0 powersave %s %s performance\ncpu1 powersave %s %s performance\ncpu2 powersave %s %s performance\ncpu3 powersave %s %s performance' "$hwmax" "$hwmax" "$hwmax" "$hwmax" "$hwmax" "$hwmax" "$hwmax" "$hwmax")
	note "the installed system's policy, which the trial must not change: $(echo "$installed" | head -1)"
	box "cat >/var/lib/flintwall/new-build.tar" <"$ROOTFS"
	check "its hash" "$(sha256sum "$ROOTFS" | cut -d' ' -f1)" "$(box 'sha256sum /var/lib/flintwall/new-build.tar' | cut -d' ' -f1)"
	make_be_from_tar "$B" /var/lib/flintwall/new-build.tar || {
		fail "couldn't make the boot environment"
		results
	}
	box "set -e; d=\$(mktemp -d); mount -t zfs -o zfsutil zroot/data/config-$B \$d
		rm -rf \$d/config \$d/candidates \$d/managed \$d/identity \$d/secrets \$d/audit \$d/firewall \$d/netdev \$d/bootstrap/first-config.json \$d/bootstrap/management-name
		umount \$d; rmdir \$d" && pass "the trial's config starts as a fresh install's" || fail "couldn't reset the trial's config"
	harness_from >/dev/null
	box 'rm -f /var/lib/flintwall/new-build.tar'
	# on_trial boots the trial and waits for its first user and root's login. $1 is the boot to leave.
	on_trial() {
		arm_trial "$B"
		_prev=$(boot_id)
		box reboot
		_t=$(date +%s)
		sleep 20
		_on=0
		while [ $(($(date +%s) - _t)) -lt 240 ]; do
			if admin '/system/identity get name' >/dev/null 2>&1; then
				root_on 60 && [ "$(root_now 2>/dev/null)" = "zroot/ROOT/$B" ] && _on=1
				break
			fi
			sleep 3
		done
		[ "$_on" = 1 ] && pass "$1: on the trial, $(($(date +%s) - _t)) s after the reboot" || {
			fail "$1: not on the trial after 240 s: $(root_now 2>/dev/null)"
			results
		}
	}
	back() {
		if wait_new_boot "$1" 300 >/dev/null; then pass "$2: the board reset by itself"; else fail "$2: no reset in 300 s"; fi
		_t=$(date +%s)
		_ok=0
		while [ $(($(date +%s) - _t)) -lt 240 ]; do
			[ "$(root_now 2>/dev/null)" = "$A" ] && {
				_ok=1
				break
			}
			sleep 2
		done
		[ "$_ok" = 1 ] && pass "$2: back on what's installed, by itself" || {
			fail "$2: not back: $(root_now 2>/dev/null)"
			results
		}
	}

	note "boot 1: nothing configured for /system/cpu"
	on_trial "boot 1"
	id1=$(boot_id)
	_t=$(date +%s)
	while [ -n "$(box /usr/libexec/flintwall/core-state 2>/dev/null)" ] && [ $(($(date +%s) - _t)) -lt 40 ]; do sleep 1; done
	check "the core has taken over" "" "$(box /usr/libexec/flintwall/core-state 2>&1)"
	check "unset: the trial left the kernel's policy as the installed system holds it" "$installed" "$(box "$kern")"
	st=$(box 'flint status /system/cpu' 2>&1)
	check_has "status: supported" "supported" "$st"
	check_has "status: the driver" "intel_pstate" "$st"
	note "a refused governor, a refused range, then a valid setting, each in its own session: a refused commit ends its session"
	echo '/system/cpu set governor=ondemand
/commit message="cpu trial: refused governor"' | admin >"$OUT/cpu-commit.log" 2>&1
	echo "/system/cpu set min-frequency=$((hwmax + 600000))kHz
/commit message=\"cpu trial: refused range\"" | admin >>"$OUT/cpu-commit.log" 2>&1
	echo "/system/cpu set min-frequency=${hwmax}kHz max-frequency=${hwmax}kHz energy-preference=performance
/commit confirm=5m message=\"cpu trial: valid\"
/confirm" | admin >>"$OUT/cpu-commit.log" 2>&1
	cut -c1-220 "$OUT/cpu-commit.log"
	check_has "governor refused with its text" "is not offered by the" "$(cat "$OUT/cpu-commit.log")"
	check_has "range refused with its text" "is outside this processor" "$(cat "$OUT/cpu-commit.log")"
	check "the valid setting is on every core, read from the kernel" "$want_pinned" "$(box "$kern")"
	st=$(box 'flint status /system/cpu' 2>&1)
	check_has "status shows the energy preference" "\"energy-preference\": \"performance\"" "$st"
	check_hasnt "no mismatch after a good write" "kernel holds" "$st"
	echo "$st" | cut -c1-200 | head -30
	back "$id1" "boot 1"
	check "the installed system's policy is as it was" "$installed" "$(box "$kern")"

	note "boot 2: the same trial again, the config committed in boot 1 is there"
	on_trial "boot 2"
	id2=$(boot_id)
	_t=$(date +%s)
	while [ -n "$(box /usr/libexec/flintwall/core-state 2>/dev/null)" ] && [ $(($(date +%s) - _t)) -lt 40 ]; do sleep 1; done
	check "after the reboot, the first reconcile applied it" "$want_pinned" "$(box "$kern")"
	check_hasnt "no mismatch after the reboot" "kernel holds" "$(box 'flint status /system/cpu' 2>&1)"
	note "a value changed behind the core's back: the periodic pass (30 s) must put it right"
	box 'echo 1200000 >/sys/devices/system/cpu/cpu2/cpufreq/scaling_max_freq'
	check "the change took, so the repair below is real" 1200000 "$(box 'cat /sys/devices/system/cpu/cpu2/cpufreq/scaling_max_freq')"
	seen=0
	fixed=0
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 50 ]; do
		case "$(box 'flint status /system/health' 2>&1)" in *cpu-mismatch*) seen=1 ;; esac
		if [ "$(box 'cat /sys/devices/system/cpu/cpu2/cpufreq/scaling_max_freq')" = "$hwmax" ]; then
			fixed=1
			break
		fi
		sleep 2
	done
	[ "$fixed" = 1 ] && pass "put right by the core's periodic pass, $(($(date +%s) - _t)) s after the change (the alarm was seen on the way: $seen)" || fail "cpu2's maximum was not put right in 50 s (the alarm was seen: $seen)"
	check "every core is as configured again" "$want_pinned" "$(box "$kern")"
	back "$id2" "boot 2"
	check "the installed system's policy is still as it was" "$installed" "$(box "$kern")"
	check "bootfs never moved" "$A" "$(bootfs_now)"
	disarm_trial "$B"
	drop_be_from_tar "$B"
	check "one boot environment left" "$A" "$(box 'zfs list -H -o name -d 1 zroot/ROOT | tail -n +2')"
	results
	;;
*)
	echo "no such phase: $PHASE"
	exit 2
	;;
esac

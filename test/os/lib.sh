# Helpers for the M1 tests. Sourced on the machine that runs them: the Proxmox host, which has qm and
# the serial socket, or a runner VM that reaches Proxmox through its API (backend.sh).
#
# Tests must be able to fail, so each one checks what it expected with pass and fail, and reads the
# real result from the serial log and the box itself, rather than assuming.

WORK=${WORK:-/root/flintwall-m1}
# The lab's settings, which run-all.sh's sync writes: the backend, and the VMs and networks it uses.
# shellcheck disable=SC1091
[ -f "$WORK/lab.env" ] && . "$WORK/lab.env"
VMID=${VMID:-902}
# The version of the image prepare fetched, so a box installed from it has fw-<version>. run-all.sh's
# prepare writes it. 1.0.0 when it hasn't, as every image was until M10.
IMG_VERSION=${IMG_VERSION:-$(cat "$WORK/image-version" 2>/dev/null || echo 1.0.0)}
# One test drives the VM at a time (vmlock.sh). Something that only reads the box, such as
# capture-trial.sh, sets VM_READ_ONLY=1.
. ./vmlock.sh
if [ -z "${VM_READ_ONLY:-}" ] && ! vm_lock "$WORK" "$VMID"; then
	echo "RESULT: FAILED"
	exit 1
fi
BOX=${BOX:-10.90.0.11}
LOG=$WORK/serial-$VMID.log
FIFO=$WORK/serial-$VMID.fifo
# ISO_TAG is empty for set 1 and "-s<n>" for another set (run-all.sh): the ISO storage is shared by all sets.
ISO=flintwall-m1${ISO_TAG:-}.iso
ANSWER_ISO=flintwall-m1${ISO_TAG:-}-answer.iso
# shellcheck source=backend.sh
. ./backend.sh
# Root's key is the harness's own, made here once: a key logs in as one account only (A-410), and the
# installer's, which is this host's, is the first user's. ssh offers it first, then its usual keys.
ROOT_KEY=${ROOT_KEY:-$WORK/root-harness-key}
[ -s "$ROOT_KEY" ] || { mkdir -p "$(dirname "$ROOT_KEY")" && ssh-keygen -q -t ed25519 -N '' -C test-harness -f "$ROOT_KEY"; }
# A box reset under a session never answers again, and with no keepalive ssh waits for it for ever:
# test 08 hung 10 minutes on one that connected a moment before the watchdog's reset. 15 s of silence
# from sshd ends it.
SSH_OPTS="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=3 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -i $ROOT_KEY -i /root/.ssh/id_rsa"
FAILED=0

PASSES=0
# need_checks <n>: the test must have passed at least n checks by results, so a test that ends early on
# a path that records no failure is not "all passed". Counts only checks in the test's own shell.
MIN_CHECKS=0
need_checks() { MIN_CHECKS=$1; }
pass() {
	PASSES=$((PASSES + 1))
	echo "PASS: $*"
}
fail() {
	echo "FAIL: $*"
	FAILED=1
}
note() { echo "--- $(date +%H:%M:%S) $*"; }
# A known gap, written down where it shows, and counted by neither pass nor fail. Each is in the
# README's list, for the owner.
gap() { echo "GAP: $*"; }
# Root, by key, once root_login_on has turned it on (A-300). The shipped image has no root login.
box() {
	ssh $SSH_OPTS "root@$BOX" "$@"
	_box_rc=$?
	box_note_rc "$_box_rc"
	return "$_box_rc"
}
# A check that expects nothing passes when the SSH call itself failed, as a failed call prints
# nothing too. box and admin leave the status of their last call in a file (a command substitution cannot
# set a variable), and the checks that expect nothing read it: 255 is ssh's own failure, not the command's.
BOX_RC_FILE=${BOX_RC_FILE:-$WORK/.box-rc}
box_note_rc() { echo "$1" >"$BOX_RC_FILE" 2>/dev/null; }
# box_failed: true when the last box or admin call was ssh's own failure. Read once, then cleared.
box_failed() {
	_rc=$(cat "$BOX_RC_FILE" 2>/dev/null)
	echo 0 >"$BOX_RC_FILE" 2>/dev/null
	[ "$_rc" = 255 ]
}
# The first user, admin, whose login shell is the CLI (A-460). Its key is the installer's.
ADMIN=admin
admin() {
	ssh $SSH_OPTS "$ADMIN@${ADMIN_ADDR:-$BOX}" "$@"
	_admin_rc=$?
	box_note_rc "$_admin_rc"
	return "$_admin_rc"
}

# check <description> <expected> <actual>
check() {
	# An empty expectation is met by a failed SSH call as well as by a command that printed nothing.
	if [ -z "$2" ] && [ -z "$3" ] && box_failed; then
		fail "$1: the ssh call itself failed (status 255), which prints nothing too"
		return
	fi
	if [ "$2" = "$3" ]; then
		pass "$1: $3"
	else
		fail "$1: got '$3', expected '$2'"
	fi
}
# check_has <description> <fixed text> <actual>
check_has() {
	case "$3" in
	*"$2"*) pass "$1" ;;
	*) fail "$1: '$2' isn't in '$3'" ;;
	esac
}
check_hasnt() {
	if [ -z "$3" ] && box_failed; then
		fail "$1: the ssh call itself failed (status 255), which prints nothing too"
		return
	fi
	case "$3" in
	*"$2"*) fail "$1: '$2' is in '$3'" ;;
	*) pass "$1" ;;
	esac
}

# skipped <why>: the test cannot run here (a second VM, an older image) and says so. It is not a pass: the
# run's verdict counts it apart and fails the run unless ALLOW_SKIPS=1, so a default run does not
# count a test that checked nothing as one that passed.
skipped() {
	echo "SKIPPED: $*"
	echo "RESULT: SKIPPED"
	exit 0
}
results() {
	# Every test reaches at least one check: a test that states no floor still may not pass with none.
	_floor=$MIN_CHECKS
	[ "$_floor" -ge 1 ] || _floor=1
	if [ "$FAILED" -eq 0 ] && [ "$PASSES" -lt "$_floor" ]; then
		echo "FAIL: only $PASSES checks passed, and this test reaches at least $_floor: it ended early"
		FAILED=1
	fi
	if [ "$FAILED" -eq 0 ]; then echo "RESULT: all passed"; else echo "RESULT: FAILED"; fi
	exit "$FAILED"
}

# The serial logger. Everything after this is on the record.
serial_start() {
	pgrep -f "$SERIAL_LOGGER $VMID " >/dev/null && return 0
	# shellcheck disable=SC2086
	nohup $SERIAL_LOGGER "$VMID" "$LOG" "$FIFO" >/dev/null 2>&1 &
	sleep 0.3
}
serial_stop() { pkill -f "$SERIAL_LOGGER $VMID " || true; }
serial_mark() {
	echo "$(date +%H:%M:%S.000) ===== $* =====" >>"$LOG"
	MARK=$(wc -l <"$LOG")
}
serial_since() { tail -n +"$((MARK + 1))" "$LOG"; }
# The logger's raw copy, $LOG.raw, keeps the escape codes the log takes out, for a check that reads
# colour (A-845): raw_mark, then raw_since for what came after it.
raw_mark() { RAW_MARK=$(wc -c <"$LOG.raw" 2>/dev/null || echo 0); }
raw_since() { tail -c +"$((${RAW_MARK:-0} + 1))" "$LOG.raw" 2>/dev/null; }
serial_wait() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "$2" ]; do
		if serial_since | grep -qE -- "$1"; then
			echo $(($(date +%s) - _start))
			return 0
		fi
		sleep 0.5
	done
	return 1
}
serial_send() { printf "$1" >"$FIFO"; }

boot_id() { box 'cat /proc/sys/kernel/random/boot_id' 2>/dev/null; }
# After reboot_box or expect_new_boot, only a different boot counts: the old one can still answer
# while it shuts down, or while it hasn't started to, and a check run on it reads the wrong boot.
#
# sshd refusing root means this boot's config has no root login, as after a fresh first config: that
# turns it on (root_login_on), as asking again would only earn the source sshd's penalty (A-186). A
# source sshd is penalising has its connection dropped, and waits longer.
wait_ssh() {
	_start=$(date +%s)
	_tried=
	while [ $(($(date +%s) - _start)) -lt "$1" ]; do
		_id=$(box 'cat /proc/sys/kernel/random/boot_id' 2>"$WORK/.ssh-err")
		if [ -n "$_id" ] && [ "$_id" != "${REBOOT_FROM:-}" ]; then
			REBOOT_FROM=
			return 0
		fi
		if grep -q 'Permission denied' "$WORK/.ssh-err" && [ -z "$_tried" ]; then
			_tried=1
			root_login_on 60 || return 1
			continue
		fi
		if grep -q 'reset by peer' "$WORK/.ssh-err"; then
			sleep 10
		fi
		sleep 1
	done
	return 1
}
# The next wait_ssh waits for a boot other than this one. For a reset from outside, such as qm reset.
expect_new_boot() { REBOOT_FROM=$(boot_id); }
# SSH comes up in the boot runlevel, and the default runlevel is still running then: the core, sealing,
# and the consoles' logins. This waits for all of it.
wait_settled() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "${1:-90}" ]; do
		box 'test -e /run/openrc/started/fw-consoles' 2>/dev/null && return 0
		sleep 1
	done
	fail "the boot's default runlevel didn't finish in ${1:-90} s"
	return 1
}
# Warnings in a boot's output, read from stdin, printed one per line: nothing printed is a clean boot
# (A-122). The console prints kernel messages only at error or worse, with loglevel=4 (A-845), so every
# kernel line on it counts, as do dmesg -r lines at <0> to <4>. OpenRC's and the shell's are found by
# their words, as the serial log has no colours to tell an ewarn from an einfo: a warning in other
# words gets past this, and test 04 also reads which services failed. What's allowed is below, each
# with its reason. Flintwall's own lines go to the kernel at <4>, or <3> for an alarm, so they count only
# if they're an alarm. Its boot steps (A-845) count when one fails.
BOOT_NOISE_OK='taints kernel\.$|Disabling lock debugging due to kernel taint'          # ZFS isn't in the kernel's tree. The kernel says so on every boot
BOOT_NOISE_OK="$BOOT_NOISE_OK|reboot: Restarting system$|reboot: Power down$"             # the kernel announcing a reboot, at emergency level, every time
BOOT_NOISE_OK="$BOOT_NOISE_OK|shpchp [0-9a-f:.]+: (pci_hp_register failed with error -16|Slot initialization failed)$" # VM: QEMU's PCI bridges
BOOT_NOISE_OK="$BOOT_NOISE_OK|sd [0-9:]+: Power-on or device reset occurred$"            # VM: virtio-scsi's unit attention on attach
BOOT_NOISE_OK="$BOOT_NOISE_OK|Spurious LAPIC timer interrupt on cpu [0-9]+$"              # VM: now and then, from the emulated timer
# VM on an AMD host: QEMU's ACPI tables have no _CPC, so amd_pstate can't drive the CPU, and says so at
# warning level on every boot. A real board whose firmware has CPPC off says the same, about its firmware.
BOOT_NOISE_OK="$BOOT_NOISE_OK|amd_pstate: The CPPC feature is supported but currently disabled by the BIOS\.$|\] Please enable it if your BIOS has the CPPC option\.$|amd_pstate: the _CPC object is not present in SBIOS or ACPI disabled$"
# Kernel 6.18.63 (new at A-755): the first serial port (IRQ 4) is described by the firmware as level/low or
# otherwise, and the kernel overrides its trigger and polarity to the legacy edge/high, and says so at warning
# level. QEMU always describes COM1 this way, so it is a VM artefact like the amd_pstate lines above (OS-1).
BOOT_NOISE_OK="$BOOT_NOISE_OK|ACPI: IRQ 4 override to edge[(]!), high[(]!)$"
BOOT_NOISE_OK="$BOOT_NOISE_OK|it87_wdt: no device$"                                       # with no timer recorded, every known one is probed (A-83)
# A CPU with these bugs, on every boot with SMT on, which is the default (A-452): /system/settings
# smt=no turns SMT off at the next boot, and these with it. The reference box has them, VMs don't.
BOOT_NOISE_OK="$BOOT_NOISE_OK|MDS CPU bug present and SMT on, data leak possible|MMIO Stale Data CPU bug present and SMT on, data leak possible|VMSCAPE: SMT on, STIBP is required for full protection"
# Alpine's initramfs writes its progress to the kernel's log with no level, which the console shows
# as it would a warning. Only these exact lines: a failure there says something else.
BOOT_NOISE_OK="$BOOT_NOISE_OK|\] (Alpine Init [0-9.]+-r[0-9]+|Loading boot drivers\.\.\.|Loading boot drivers: ok\.|Mounting root\.\.\.|Mounting root: ok\.)$"
BOOT_NOISE_OK=${BOOT_NOISE_EXTRA:+$BOOT_NOISE_EXTRA|}$BOOT_NOISE_OK
boot_warnings() {
	tr -d '\r' | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g' | sed 's/^<[0-4]>//' | ok=$BOOT_NOISE_OK awk '
		BEGIN { ok = ENVIRON["ok"] }
		/flintwall(-zbm)?: / { if ($0 ~ /ALARM|ERROR|[Ww]arn/) print; next }
		$0 ~ ok { next }
		/\[ *[0-9]+\.[0-9]+\] |\[ !! \]|ERROR|[Ee]rror|WARN|[Ww]arn|ALARM|not writable|[Uu]nable to|can.t |[Cc]annot|No such file|not found|line [0-9]+:|[Ff]ailed|Call Trace|segfault/ { print }'
}
# This boot's kernel messages at warning or worse
kernel_warnings() { box 'dmesg -r' | grep -aE '^<[0-4]>' | boot_warnings; }
# This boot's lines in Flintwall's boot log
boot_log_now() { box 'since=$(date -u -d @$(($(date +%s) - $(cut -d. -f1 /proc/uptime) - 2)) +%FT%TZ); awk -v t="$since" "\$1 >= t" /var/log/flintwall-boot.log'; }

# Run on a box, this leaves it as if nothing has ever been committed. The next core to start is a first boot.
# It removes the master key, so it removes every secret store the key opens too (commit.SecretStores:
# /config/secrets, /config/certs/keys and /config/ha/keys, with the HA pair key the core makes on its
# first start): with any of them still holding a secret, the core makes no new key (A-1285), and every
# first config with a user in it is refused, as the secret store can't be written.
NEVER_COMMITTED='rc-service flintwalld stop >/dev/null 2>&1; rc-service flintwalld zap >/dev/null 2>&1; rm -rf /config/config /config/candidates /config/managed /config/identity /config/secrets /config/certs /config/ha /config/audit /config/firewall /config/netdev /var/lib/flintwall/keys /var/lib/flintwall/iproute2/*; rm -f /config/bootstrap/first-config.json /config/bootstrap/management-name; sync'
wait_down() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "$1" ]; do
		box true 2>/dev/null || return 0
		sleep 1
	done
	return 1
}
# partner_gb: the size in GB for a disk that must match the box's first disk (scsi0): that disk's current size
# when it is larger than 16, else 16. A smaller partner is refused by the product (a mirror partner can't be
# smaller), so fixed-size partners fail on a box whose disk has been grown. Tests that want a smaller disk say so.
partner_gb() {
	_g=$(qm config "$VMID" | sed -n 's/^scsi0: .*size=\([0-9]*\)G.*/\1/p')
	[ "${_g:-0}" -gt 16 ] && echo "$_g" || echo 16
}

wait_stopped() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "$1" ]; do
		qm status "$VMID" | grep -q stopped && return 0
		sleep 1
	done
	return 1
}

power_off() {
	box poweroff 2>/dev/null
	wait_stopped 60 || qm stop "$VMID" >/dev/null
	wait_stopped 20
}

# A boot that the box itself ordered, seen from outside. A reboot asked for while OpenRC is still
# starting the default runlevel waits until it has finished, as init only acts on it then. So this
# waits for the box to go, and says so if it doesn't, and the next wait_ssh waits for the new boot.
reboot_box() {
	serial_mark "${1:-reboot}"
	REBOOT_FROM=$(boot_id)
	if [ -z "$REBOOT_FROM" ]; then
		fail "${1:-reboot}: the box didn't answer before the reboot"
		return 1
	fi
	box reboot 2>/dev/null
	wait_down 150 || fail "${1:-reboot}: the box was still up 150 s after being told to reboot"
}

cold_boot() {
	serial_mark "${1:-cold boot}"
	qm start "$VMID" >/dev/null
}

mac_of() { qm config "$VMID" | sed -n "s/^$1: virtio=\([0-9A-Fa-f:]*\),.*/\1/p" | tr 'A-F' 'a-f'; }

# The Proxmox host's own key: the same key the box must then accept. Read at run time, and only
# ever put on an answer file on the host, as a real box's would be.
pubkey() { cat /root/.ssh/id_rsa.pub; }

# Empty disks and a firmware that has never seen this box, as a new machine would be.
blank_box() {
	qm stop "$VMID" >/dev/null 2>&1
	wait_stopped 30
	sleep 1
	for d in $(qm config "$VMID" | sed -n 's/^\(scsi[0-9]\): .*/\1/p'); do
		path=$(disk_path "$d")
		lvchange -ay "$path" 2>/dev/null
		blkdiscard -f "$path" 2>/dev/null || dd if=/dev/zero of="$path" bs=1M count=64 conv=fsync status=none
	done
	reset_nvram
}

# Writes an answer file onto an ISO of its own, as a second disc. Takes the text on stdin.
answer_media() {
	dir=$(mktemp -d)
	mkdir -p "$dir/flintwall"
	cat >"$dir/flintwall/answer.conf"
	mkdir -p "$ISO_DIR"
	genisoimage -quiet -V FWANSWER -r -o "$ISO_DIR/$ANSWER_ISO" "$dir"
	rm -rf "$dir"
	iso_publish "$ISO_DIR/$ANSWER_ISO"
}

# Boots the installer, with the second disc holding the answer if ANSWER_MEDIA isn't "none".
boot_installer() {
	qm set "$VMID" --ide2 "$ISO_STORE:iso/$ISO,media=cdrom" --boot order=ide2 >/dev/null
	if [ "${ANSWER_MEDIA:-answer}" = none ]; then
		qm set "$VMID" --delete ide3 >/dev/null 2>&1
	else
		qm set "$VMID" --ide3 "$ISO_STORE:iso/$ANSWER_ISO,media=cdrom" >/dev/null
	fi
	serial_mark "${1:-installer}"
	qm start "$VMID" >/dev/null
}

# What the firmware does by itself: no bootindex reaches OVMF, so BootOrder decides, as on a real
# board. Leaves the installer's disc in if asked, as an operator often does.
to_real_boot_order() {
	if [ "${1:-}" != keep-cd ]; then
		qm set "$VMID" --delete ide2 >/dev/null 2>&1
	fi
	qm set "$VMID" --delete ide3 >/dev/null 2>&1
	# boot: c is the old form, with no bootdisk, and sends no bootindex at all. With none set, or
	# order=, OVMF rewrites BootOrder from QEMU's list on each boot, which a real board doesn't do.
	qm set "$VMID" --boot c >/dev/null
}

# The whole unattended install, leaving the box powered off. The answer comes in a file, never a
# pipe: a function at the end of a pipe runs in a subshell, and its failures would be lost.
#
#   install_box <answer file> [label]
install_box() {
	answer_media <"$1"
	shift
	blank_box
	boot_installer "install: ${1:-unattended}"
	_t0=$(date +%s)
	if ! serial_wait 'flintwall-install: DONE|flintwall-install: FAILED' 400 >/dev/null; then
		fail "the installer said nothing final in 400 s"
		return 1
	fi
	if serial_since | grep -q 'flintwall-install: FAILED'; then
		fail "the installer failed: $(serial_since | grep 'flintwall-install: FAILED' | head -1 | cut -c14-300)"
		return 1
	fi
	INSTALL_SECONDS=$(($(date +%s) - _t0))
	pass "unattended install finished in $INSTALL_SECONDS s from power on"
	# on-success=poweroff, so the disc can come out before the firmware sees it again
	if ! wait_stopped 60; then
		fail "the box didn't power off after the install"
		qm stop "$VMID" >/dev/null
		wait_stopped 20
	fi
}

# The answer most tests use. Extra lines come as arguments.
base_answer() {
	cat <<EOF
answer-version=1
action=install
wipe=yes
on-success=poweroff
disks=${DISKS:-/dev/sda}
hostname=${ANSWER_HOSTNAME:-fw-test}
serial=ttyS0,115200n8
display=yes
primary=${PRIMARY:-serial}
mgmt-port=mac:$(mac_of net0)
mgmt-ipv4=$BOX/24
mgmt-gateway4=10.90.0.1
dns=192.0.2.53 2001:db8::53
admin-ssh-key=$(pubkey)
EOF
	# Always a password, as a console takes nothing else (A-131), and the key as well
	echo "admin-password-hash=${PASS_HASH:-$(test_password_hash)}"
	for line in "$@"; do echo "$line"; done
}

# Installs and boots to SSH. LABEL names it in the log.
install_and_boot() {
	base_answer "$@" >"$WORK/answer.conf"
	install_box "$WORK/answer.conf" "${LABEL:-base}" || return 1
	to_real_boot_order
	cold_boot "first boot"
	# The first user's CLI first, which turns root's login on (A-300), then root.
	if first_boot_root 150; then
		pass "first boot answers SSH, as the first user and then as root"
	else
		fail "first boot: no SSH as the first user and root in 180 s"
		return 1
	fi
}

# The test password: random, for this lab's VMs only, and kept on the Proxmox host between tests.
test_password() {
	[ -s "$WORK/test-password" ] || head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$WORK/test-password"
	cat "$WORK/test-password"
}
# admin's password is the installer's (A-460), which the answer gives as an argon2id hash, made by the
# image's own fw-platform, which run-all.sh's sync puts here. The hash is salted, so it differs each time.
test_password_hash() {
	[ -x "$WORK/fw-platform" ] || {
		echo "test_password_hash: no $WORK/fw-platform: run run-all.sh's binaries and sync stages" >&2
		return 1
	}
	printf '%s
' "$(test_password)" | "$WORK/fw-platform" hash-password
}

# Waits for the first user's CLI, which answers once the core has committed the first config.
wait_admin() {
	_start=$(date +%s)
	while [ $(($(date +%s) - _start)) -lt "${1:-150}" ]; do
		admin '/system/identity print' >/dev/null 2>&1 && return 0
		sleep 2
	done
	return 1
}

# A-300's harness procedure, from 12-testing.md: root's login by key, the harness's own, turned on
# through the first user's CLI, which reaches the core on its local socket. One script, so /confirm
# comes from the session that made the commit. admin's password is already the installer's (A-460),
# so the harness leaves it alone, and the tests read that it works. Root's key is allowed from the lab
# networks the harness reaches the box on, on both families: ROOT_FROM, which a real box sets to its
# own. Does nothing if root already logs in.
ROOT_FROM=${ROOT_FROM:-10.90.0.0/24,10.92.0.0/24,2001:db8:90::/64,2001:db8:92::/64}
root_login_on() {
	wait_admin "${1:-150}" || {
		fail "the first user's CLI didn't answer, so root's login can't be turned on"
		return 1
	}
	if [ "$(admin '/system/service/ssh get root-login' 2>/dev/null)" = key ]; then
		box true 2>/dev/null && return 0
		fail "root-login is already key, and root's key doesn't log in"
		return 1
	fi
	for _try in 1 2; do
		_out=$(admin 2>&1 <<EOF
/system/user/root-key add key="$(cat "$ROOT_KEY.pub")" allowed-from=$ROOT_FROM comment=test-harness
/system/service/ssh set root-login=key
/commit confirm=5m message="test harness: root login (A-300)"
/confirm
EOF
		)
		_rc=$?
		# A commit of admin's still waiting for its confirm, which a session that went away left: it
		# reverts by itself in its 5 minutes, after which this can go again. Said, as it shouldn't happen.
		case "$_out" in *"waiting for confirmation"*) ;; *) break ;; esac
		[ "$_try" = 1 ] || break
		note "a commit of admin's is waiting for its confirm: $(echo "$_out" | grep -a 'waiting for confirmation' | cut -c1-160). Waiting for it to revert"
		admin '/system/history print' 2>&1 | tail -4 | cut -c1-160
		sleep 320
	done
	if [ "$_rc" -ne 0 ]; then
		fail "turning root's login on: exit $_rc: $(echo "$_out" | tail -3 | tr '\n' ' ' | cut -c1-300)"
		return 1
	fi
	# A few tries, spaced, as each refusal adds to sshd's penalty for this source.
	for _wait in 2 10 20; do
		sleep "$_wait"
		box true 2>/dev/null && return 0
	done
	fail "root's login was turned on, and root still can't log in"
	return 1
}

# A box's first boot after an install, or after its config was reset: the first user's CLI, then root.
first_boot_root() {
	root_login_on "${1:-150}" && wait_ssh 60
}

# The box is up on a normal install, as the last test left it, or it gets one.
ensure_box() {
	if qm status "$VMID" | grep -q running && box 'test -d /etc/flintwall && zpool get -H -o value health zroot >/dev/null' 2>/dev/null; then
		return 0
	fi
	if qm status "$VMID" | grep -q stopped && [ -z "${ENSURE_REINSTALL:-}" ]; then
		cold_boot "ensure_box"
		if wait_ssh 150; then return 0; fi
		qm stop "$VMID" >/dev/null
	fi
	PASS_HASH=$(test_password_hash)
	export PASS_HASH
	install_and_boot || results
}

# Logs in on serial as the first user, reading what the console prints. Leaves its CLI open. Root has
# no console login (A-125): a root shell is serial_root's.
serial_login() {
	serial_send '\r'
	serial_wait 'login:' 20 >/dev/null || return 1
	serial_send "$ADMIN\r"
	serial_wait 'Password:' 10 >/dev/null || return 1
	serial_send "$1\r"
}
# A root shell on serial, as the product gives one: the first user's CLI, then /system/shell, which the
# core relays (A-126), or with the core not answering, the CLI's rescue set's shell (A-125). Leaves the
# shell open, at its prompt. serial_root_exit leaves both.
serial_root() {
	serial_mark "${2:-serial root}"
	serial_login "$1" || return 1
	serial_wait "\\[$ADMIN@[^]]*\\] >|<RESCUE> >|Login incorrect" 30 >/dev/null || return 1
	if serial_since | grep -aq 'Login incorrect'; then return 1; fi
	if serial_since | grep -aq '<RESCUE> >'; then
		serial_send 'shell\r'
	else
		serial_send '/system/shell\r'
	fi
	# A shell that's just started can drop what's typed before its first prompt, so this waits for one,
	# and asks twice.
	serial_wait '[#$] *$' 10 >/dev/null
	sleep 1
	for _try in 1 2; do
		serial_send '\recho ROOT$((40+2))-$(id -u)\r'
		serial_wait 'ROOT42-0' 10 >/dev/null && return 0
	done
	return 1
}
# zbm_recovery <command>: the boot menu's recovery shell, the way in when nothing can log in (A-454).
# Resets the VM, opens the menu on serial, waits for the shell's prompt, which is flintwall-recovery
# (A-840), imports the pool read-write, runs the command, exports the pool, and resets again, so the
# box boots the default. Returns the command's status.
zbm_recovery() {
	serial_mark "boot menu recovery: $1"
	qm reset "$VMID"
	serial_wait 'Booting zroot/ROOT/[^ ]* in' 120 >/dev/null || return 1
	serial_send '\033'
	sleep 3
	serial_send '\022'
	serial_wait 'flintwall-recovery .*>' 20 >/dev/null || return 1
	serial_send "zpool export -a; zpool import -N zroot && $1; echo RECOVERY\$((40+2))=\$?; zpool export -a; echo EXPORTED\$((40+2))\r"
	serial_wait 'EXPORTED42' 60 >/dev/null || return 1
	_rc=$(serial_since | sed -n 's/.*RECOVERY42=\([0-9]*\).*/\1/p' | tail -1)
	REBOOT_FROM=
	qm reset "$VMID"
	[ "$_rc" = 0 ]
}
serial_root_exit() {
	serial_send 'exit\r'
	sleep 2
	serial_send '/quit\r'
	sleep 2
}

# pw_ssh <address> <password> <command...>: logs in with that password and nothing else, with no
# extra packages on this host. No key is tried, and nothing is typed anywhere. As the first user, whose
# shell is the CLI, so the command is a CLI command, or PW_USER, such as root, to show it's refused.
pw_ssh() {
	_addr=$1
	_pw=$2
	shift 2
	_ask=$(mktemp)
	printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$_pw" >"$_ask"
	chmod 700 "$_ask"
	SSH_ASKPASS=$_ask SSH_ASKPASS_REQUIRE=force DISPLAY=:0 ssh -o PreferredAuthentications=password \
		-o PubkeyAuthentication=no -o NumberOfPasswordPrompts=1 -o StrictHostKeyChecking=no \
		-o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=4 "${PW_USER:-$ADMIN}@$_addr" "$@" <"${PW_STDIN:-/dev/null}"
	_rc=$?
	rm -f "$_ask"
	return $_rc
}

# Types into the display console, through the VM's emulated keyboard.
display_type() {
	printf '%s' "$1" | sed 's/./&\n/g' | while IFS= read -r ch; do
		case "$ch" in
		"") continue ;;
		" ") key=spc ;;
		/) key=slash ;;
		-) key=minus ;;
		.) key=dot ;;
		=) key=equal ;;
		[A-Z]) key="shift-$(echo "$ch" | tr 'A-Z' 'a-z')" ;;
		*) key=$ch ;;
		esac
		qm sendkey "$VMID" "$key"
	done
	qm sendkey "$VMID" ret
}

# Pointing a test at a real box, with no qm and no serial log. REAL_BOX=root@address. Only tests that
# stay on the box itself run this way, as nothing may reach its network but SSH.
if [ -n "${REAL_BOX:-}" ]; then
	SSH_BIN=${SSH_BIN:-ssh}
	box() {
		$SSH_BIN $SSH_OPTS "$REAL_BOX" "$@"
		_box_rc=$?
		box_note_rc "$_box_rc"
		return "$_box_rc"
	}
	serial_start() { :; }
	serial_mark() { :; }
	serial_since() { :; }
	ensure_box() { :; }
fi

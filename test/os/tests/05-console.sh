#!/bin/sh
# T-CONSOLE-1. Serial is read from the VM's serial port. The display is read two ways: the kernel's
# own copy of the screen, /dev/vcs1, and QEMU's screen dump, kept as evidence for a person to look at.
# Keys for the display go through the VM's emulated keyboard.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

PW=$(test_password)
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=console install_and_boot || results

note "kernel messages reach both consoles, at the level the catalogue sets: errors and worse (A-845)"
T=$(date +%s)
box "echo '<3>console-token-$T' >/dev/kmsg; echo '<4>warning-token-$T' >/dev/kmsg; echo '<7>debug-token-$T' >/dev/kmsg"
sleep 2
check_has "an error reached serial" "console-token-$T" "$(cat "$LOG")"
check_has "an error reached the display" "console-token-$T" "$(box 'cat /dev/vcs1')"
check_hasnt "a warning reached neither, serial" "warning-token-$T" "$(cat "$LOG")"
check_hasnt "a warning reached neither, display" "warning-token-$T" "$(box 'cat /dev/vcs1')"
check_hasnt "control: a debug message reached neither, serial" "debug-token-$T" "$(cat "$LOG")"
check_hasnt "control: a debug message reached neither, display" "debug-token-$T" "$(box 'cat /dev/vcs1')"
check_has "and the warning and the debug message did reach the kernel's log" "warning-token-$T debug-token-$T" "$(box dmesg | tail -5 | grep -o '[a-z]*-token-[0-9]*' | grep -v console | tr '\n' ' ' | sed 's/ $//')"
check "the kernel's console level is err's, 4" 4 "$(box 'cut -f1 /proc/sys/kernel/printk')"
check_has "and the command line's" "loglevel=4" "$(box cat /proc/cmdline)"

# A-845: the boot's steps and the login screen. The steps are read on serial, where they're plain, and
# on the display, where they're in colour: /dev/vcsa1 is the display's characters with their
# attributes, which say the colour.
with_root_writable() {
	_be=$(box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts")
	box "zfs set readonly=off $_be; mount -o remount,rw /; $1; mount -o remount,ro /; zfs set readonly=on $_be"
}
# display_fg <text>: the foreground colour of the last place <text> is on the display, in the Linux
# console's palette, VGA order, bright bit left out: 2 green, 4 red, 6 yellow, 7 the default grey.
# "none" if it isn't there.
display_fg() {
	box 'od -An -v -tu1 /dev/vcsa1' | awk -v t="$1" '
		{ for (i = 1; i <= NF; i++) b[n++] = $i }
		END {
			for (i = 4; i + 1 < n; i += 2) { s = s sprintf("%c", (b[i] < 32 || b[i] > 126) ? 32 : b[i]); a[k++] = b[i + 1] }
			p = 0; last = 0
			while ((q = index(substr(s, p + 1), t)) > 0) { p += q; last = p }
			if (last) print a[last - 1] % 8; else print "none"
		}'
}
STEPS="Firewall loaded|Interfaces up|Forwarding on|Services started|Addons started"
# The step lines of a capture, in the order they came, colour codes taken out.
step_lines() { tr -d '\r' | sed 's/\x1b\[[0-9;]*m//g' | grep -aoE "\[(  ok   | failed|waiting)\] ($STEPS|Forwarding off)[^[]*" | sed 's/ *$//'; }
ESC=$(printf '\033')
NAME=fw-test

note "A-845: a normal boot shows each step ok, then the login screen, on serial and the display"
# Colour on serial is read from the logger's raw copy, as the log takes escape codes out. A logger
# started before it kept one is started again.
[ -e "$LOG.raw" ] || { serial_stop; serial_start; }
raw_mark
reboot_box "boot steps, a normal boot"
wait_ssh 120 || fail "no SSH after the reboot"
wait_settled
serial_wait "$NAME login:" 30 >/dev/null || fail "no '$NAME login:' prompt on serial"
boot=$(serial_since)
steps=$(echo "$boot" | step_lines)
echo "$steps"
# The forwarding step says what the kernel has, so what it should say is read from the kernel.
case "$(box 'cat /proc/sys/net/ipv4/ip_forward /proc/sys/net/ipv6/conf/all/forwarding' | tr -d '\n')" in
11) FWD="Forwarding on" ;;
10) FWD="Forwarding on, IPv4 only" ;;
01) FWD="Forwarding on, IPv6 only" ;;
*) FWD="Forwarding off" ;;
esac
check "the five steps, in order, each ok, forwarding as the kernel has it" "[  ok   ] Firewall loaded|[  ok   ] Interfaces up|[  ok   ] $FWD|[  ok   ] Services started|[  ok   ] Addons started" "$(echo "$steps" | tr '\n' '|' | sed 's/|$//')"
check_has "control: the boot read is this boot, from the boot menu" "Booting zroot/ROOT/fw-$IMG_VERSION in" "$boot"
raw=$(raw_since)
check_has "control: serial's raw copy has this boot, codes kept: the boot menu's" "$ESC[" "$raw"
check_has "and the steps" "Addons started" "$raw"
check "no colour codes on serial's steps or login screen" "" "$(echo "$raw" | grep -a "loaded\|Interfaces up\|Forwarding\|started\|$NAME login:\|Core:" | grep -a "$ESC")"
check "the state file says the same, and that the core has said it all" "firewall ok|interfaces ok|forwarding ok|services ok|addons ok|end" "$(box 'cat /run/flintwall/boot-steps' | tr '\n' '|' | sed 's/|$//')"
screen=$(echo "$boot" | tr -d '\r' | sed -n '/Addons started/,$p')
echo "$screen" | tail -6
check_has "the login screen's first line: the version and the box's name" "Flintwall $IMG_VERSION  ·  $NAME" "$screen"
check_has "the core's state" "Core: running" "$screen"
check_has "the prompt names the box" "$NAME login:" "$screen"
check "nothing else on it: no management port line, which went below the console's level" "" "$(echo "$screen" | grep -a 'management port\|SHA256\|ssh-ed25519')"
check "and no address of the box" "" "$(echo "$boot" | grep -aF "$BOX")"
check_has "control: the boot log still says the management port and its address" "management port" "$(box 'tail -50 /var/log/flintwall-boot.log')"
vcs=$(box 'cat /dev/vcs1')
check_has "the display has the steps" "[  ok   ] Addons started" "$vcs"
# /dev/vcs1 has the font's own byte for the middle dot, not UTF-8, so any one byte there.
check "and the login screen" 1 "$(echo "$vcs" | LC_ALL=C grep -ac "Flintwall $IMG_VERSION  .  $NAME")"
check_has "and its prompt" "$NAME login:" "$vcs"
check "the display's ok is green" 2 "$(display_fg '[  ok   ] Addons')"
check "the core's running is green" 2 "$(display_fg 'running')"
check "control: the label beside it is the default grey, so this read tells colours apart" 7 "$(display_fg 'Addons started')"
screenshot boot-steps-display

note "A-845: serial-color on gives serial the display's colours; Enter shows the screen again, as it is now"
box "printf '%s\n' '/system/console set serial-color=yes' '/commit message=\"test: serial colour\"' | flint" >/dev/null
check_has "the console file says so" "SERIAL_COLOR=yes" "$(box cat /run/flintwall/console.env)"
serial_mark "serial colour on"
raw_mark
serial_send '\r'
serial_wait "$NAME login:" 15 >/dev/null || fail "no prompt after Enter"
sleep 1
check_has "serial's running is green" "Core: ${ESC}[1;32mrunning${ESC}[0m" "$(raw_since)"

note "A-845: the core stopped: not running, red on the display, and on serial with serial-color on"
box 'rc-service flintwalld stop >/dev/null 2>&1'
if box 'pidof flintwalld' >/dev/null; then fail "control: the core is still running"; else pass "control: the core is stopped"; fi
serial_mark "the core stopped"
raw_mark
serial_send '\r'
serial_wait "$NAME login:" 15 >/dev/null || fail "no prompt after Enter"
sleep 1
check_has "serial says the core isn't running, red" "Core: ${ESC}[1;31mnot running${ESC}[0m" "$(raw_since)"
display_type ""
sleep 2
check_has "the display says it" "Core: not running" "$(box 'cat /dev/vcs1')"
check "in red" 4 "$(display_fg 'not running')"
box 'rc-service flintwalld start >/dev/null 2>&1'
sleep 3
box "printf '%s\n' '/system/console set serial-color=no' '/commit message=\"test: serial colour off\"' | flint" >/dev/null
check_has "control: and off again" "SERIAL_COLOR=no" "$(box cat /run/flintwall/console.env)"
serial_mark "serial colour off"
raw_mark
serial_send '\r'
serial_wait "$NAME login:" 15 >/dev/null || fail "no prompt after Enter"
sleep 1
check_has "the core back: running" "Core: running" "$(serial_since)"
check_has "control: the raw copy has the screen" "Core: running" "$(raw_since)"
check "and plain on serial" "" "$(raw_since | grep -a 'Core:' | grep -a "$ESC")"

note "A-845: a step that fails says so, red, and the box stays closed: the kernel refuses the firewall"
# The core's own arguments, with an nft that refuses every ruleset, as test 13 does. The core runs its
# failsafe, which that nft refuses too, so the fixed table stays, and SSH on management with it.
args=$(box 'tr "\0" "\n" </proc/$(pidof flintwalld)/cmdline | tail -n +2 | tr "\n" " "')
check_has "control: the core's arguments were read" "--boot-steps=/run/flintwall/boot-steps" "$args"
box "printf '%s\n' '#!/bin/sh' 'case \" \$* \" in *\" -c \"*) ;; *\" -f \"*) cat >/dev/null; echo refused by this test >&2; exit 1 ;; esac' 'exec /usr/sbin/nft \"\$@\"' >/tmp/test-nft"
with_root_writable "cp /tmp/test-nft /usr/libexec/flintwall/test-nft; chmod 755 /usr/libexec/flintwall/test-nft; echo 'command_args=\"$args --nft=/usr/libexec/flintwall/test-nft\"' >/etc/conf.d/flintwalld"
reboot_box "boot steps, the firewall refused"
wait_ssh 120 || fail "no SSH with the firewall refused"
wait_settled
serial_wait "$NAME login:" 30 >/dev/null || fail "no prompt with the firewall refused"
sleep 2
steps=$(serial_since | step_lines)
echo "$steps"
check_has "the firewall's step failed, with the refusal" "[ failed] Firewall loaded: " "$steps"
check_hasnt "and it never said ok" "[  ok   ] Firewall loaded" "$steps"
check_has "nor did forwarding: failed" "[ failed] Forwarding on" "$steps"
# This nft refuses the failsafe's ruleset too, so the note says the failsafe didn't load, and doesn't
# call what's in force the failsafe state: the fixed table is, as the next checks read.
check_has "the note says the failsafe state didn't load either, with nft's refusal" "The failsafe state didn't load either: " "$(serial_since)"
check_hasnt "and doesn't say the failsafe state is in force" "The box is in its failsafe state" "$(serial_since)"
check_has "and why the boot's apply failed" "Why: apply firewall: " "$(serial_since)"
check "the fixed table is what's in force" "table inet flintwall_bootstrap" "$(box 'nft list tables')"
check "and forwarding is off, IPv4" 0 "$(box cat /proc/sys/net/ipv4/ip_forward)"
check "and IPv6" 0 "$(box cat /proc/sys/net/ipv6/conf/all/forwarding)"
check_has "the state file has the failures" "firewall failed" "$(box cat /run/flintwall/boot-steps)"
check "the display's failed is red" 4 "$(display_fg '[ failed] Addons')"
screenshot boot-steps-failed
with_root_writable 'rm -f /etc/conf.d/flintwalld /usr/libexec/flintwall/test-nft'

note "A-845: the core never starting: the steps it didn't show are failed, from the console service"
with_root_writable 'echo command_args=--root=/nonexistent/place >/etc/conf.d/flintwalld'
reboot_box "boot steps, the core fails"
wait_ssh 120 || fail "no SSH with the core failing"
wait_settled
serial_wait "$NAME login:" 60 >/dev/null || fail "no prompt with the core failing"
sleep 2
steps=$(serial_since | step_lines)
echo "$steps"
check_has "the firewall's step isn't ok: failed, or waiting while the supervisor tries again" "Firewall loaded: the core " "$steps"
check_hasnt "and none is ok" "[  ok   ]" "$steps"
check_has "under them, what's in force" "fixed bootstrap firewall is in force" "$(serial_since)"
_t=$(date +%s)
while box 'pidof flintwalld' >/dev/null && [ $(($(date +%s) - _t)) -lt 60 ]; do sleep 2; done
if box 'pidof flintwalld' >/dev/null; then fail "control: the core is still running"; else pass "control: the core isn't running"; fi
serial_mark "Enter, the core failed"
serial_send '\r'
serial_wait "$NAME login:" 15 >/dev/null || fail "no prompt after Enter"
check_has "the login screen says not running" "Core: not running" "$(serial_since)"
display_type ""
sleep 2
check "red on the display" 4 "$(display_fg 'not running')"
with_root_writable 'rm -f /etc/conf.d/flintwalld'
reboot_box "boot steps, back to normal"
wait_ssh 120 || fail "no SSH after putting the core back"
wait_settled
serial_wait "$NAME login:" 30 >/dev/null
check "control: back to five steps ok" 5 "$(serial_since | step_lines | grep -c '^\[  ok   \]')"

note "what the box says its consoles are"
box 'cat /proc/consoles'
check_has "the kernel's console list has serial" ttyS0 "$(box cat /proc/consoles)"
check_has "and the display" tty0 "$(box cat /proc/consoles)"
check "speed on the serial port" 115200 "$(box 'stty -F /dev/ttyS0 speed')"
check "two login prompts running" 2 "$(box "ps -o args | grep -c '[g]etty-loop '")"
check "each is Flintwall's login program, which getty runs in its place (A-125)" 2 "$(box "ps -o args | grep -c '[f]lint-auth login'")"

note "login on serial and on the display, with the network down"
NET0=$(qm config "$VMID" | sed -n 's/^net0: //p')
serial_mark "console logins, link down"
qm set "$VMID" --net0 "$NET0,link_down=1" >/dev/null
sleep 2
if box true 2>/dev/null; then fail "control: SSH still answers with the link down"; else pass "control: the link is really down"; fi

# The first user, admin, with the installer's password (A-460). Root has no console login: the
# way to a shell is the CLI's /system/shell (A-125, A-126).
serial_send '\r'
serial_wait 'login:' 20 >/dev/null || fail "no login prompt on serial"
serial_send "$ADMIN\r"
serial_wait 'Password:' 10 >/dev/null || fail "no password prompt on serial"
serial_send 'wrong-password\r'
if serial_wait 'Login incorrect' 10 >/dev/null; then pass "serial refuses a wrong password"; else fail "serial took a wrong password, or said nothing"; fi
sleep 4
if serial_root "$PW" "serial, good password"; then pass "logged in on serial as admin, into the CLI, and /system/shell is root, network down"; else fail "no CLI and shell on serial"; fi
check_has "the login landed in the CLI" "[$ADMIN@fw-test] >" "$(serial_since)"
serial_send 'echo TOKEN$((40+2)) >/tmp/serial-login; echo TOKEN$((40+3))\r'
if serial_wait 'TOKEN43' 15 >/dev/null; then pass "and ran a command there"; else fail "no shell on serial"; fi
serial_root_exit

display_type "$ADMIN"
sleep 1
display_type "$PW"
sleep 4
display_type "/system/shell"
sleep 4
display_type "touch /tmp/display-login"
sleep 2
screenshot display-login
qm set "$VMID" --net0 "$NET0" >/dev/null
wait_ssh 30 || fail "SSH didn't come back with the link"
check "the command typed on the display ran" 0 "$(box 'test -e /tmp/display-login; echo $?')"
check_has "and the kernel's copy of the screen has the prompt" "touch /tmp/display-login" "$(box 'cat /dev/vcs1')"
check "the serial command ran too" TOKEN42 "$(box cat /tmp/serial-login)"
check_has "and the CLI's prompt is on it" "[$ADMIN@fw-test] >" "$(box 'cat /dev/vcs1')"
check_has "and the shell's" "fw-test:/#" "$(box 'cat /dev/vcs1')"
display_type "exit"
sleep 2
display_type "/quit"

note "the boot menu: on serial when it's primary, and takes keys there"
reboot_box "menu on serial"
if serial_wait "Booting zroot/ROOT/fw-$IMG_VERSION in" 90 >/dev/null; then pass "the menu's countdown is on serial"; else fail "no menu on serial"; fi
# A-840: the menu says Flintwall, with the boot environment's version, and credits ZFSBootMenu with
# its version and the build that made it. The countdown line above is upstream's own text, so it's
# the control that this capture reads the screen these lines are on.
sleep 1
ZBM_V=$(sed -n 's/^ZBM_VERSION=v//p' "$WORK/image/platform.conf")
CREDIT="ZFSBootMenu $ZBM_V - built by Flintwall $IMG_VERSION, commit "
countdown=$(serial_since)
echo "$countdown" | grep -a 'Flintwall\|ZFSBootMenu\|Booting' | cut -c1-160
check_has "the countdown is Flintwall's, with the boot environment's version (A-840)" "Flintwall $IMG_VERSION" "$countdown"
check_has "and its last line credits ZFSBootMenu, with the build that made the menu" "$CREDIT" "$countdown"
screenshot menu-primary-serial
serial_mark "the menu, opened on serial"
serial_send '\033'
if serial_wait 'Boot Environment|boot environment|\[ENTER\] boot|ENTER' 20 >/dev/null; then pass "Escape on serial opened the menu"; else fail "Escape on serial didn't open the menu"; fi
sleep 3
menu=$(serial_since)
echo "$menu" | tail -12 | cut -c1-160
check_has "control: this capture has the menu's key help, upstream's text" "[CTRL+R] recovery shell" "$menu"
check_has "the boot environment's line starts with Flintwall and its version (A-840)" "Flintwall $IMG_VERSION - zroot/ROOT/fw-$IMG_VERSION (default" "$menu"
check_has "the key help ends with the ZFSBootMenu credit" "$CREDIT" "$menu"
check_has "the tab line is Flintwall's" "Flintwall - [ Boot Environments ]" "$menu"
screenshot menu-open-primary-serial
serial_send '\r'
wait_ssh 90 && pass "Enter on serial booted the default" || fail "no boot after Enter"

note "changing the consoles: what it says, and then what happens"
# The core keeps the consoles as its config says (A-2430): a console set by hand, behind its back, is
# drift it puts back within seconds. This part tests fw-platform's own command and what the next boot
# does with its lines (the settings' own path, through the config, is test 21), so the core is stopped
# while the command is by hand; the reboot that follows starts it again.
# OpenRC ignores a stop of a service that is still "starting", answering 0 and printing nothing, and the
# core is "starting" until its start_post has seen it take the firewall over (up to 15 s into the boot, and
# SSH is up long before that). So wait for "started" first, then stop, then wait for the process to be
# gone, each bounded and said loudly when it isn't.
core_off() {
	_n=0
	while [ "$_n" -lt 60 ] && ! box 'rc-service flintwalld status 2>&1 | grep -q "status: started"'; do sleep 1; _n=$((_n + 1)); done
	[ "$_n" -lt 60 ] || fail "control: the core never reached started (60 s): $(box 'rc-service flintwalld status 2>&1')"
	_stop=$(box 'rc-service flintwalld stop 2>&1')
	_n=0
	while [ "$_n" -lt 30 ] && box 'pidof flintwalld' >/dev/null; do sleep 1; _n=$((_n + 1)); done
	if box 'pidof flintwalld' >/dev/null; then fail "control: the core is still running 30 s after stop: $_stop"; else pass "control: the core is stopped, so it puts nothing back"; fi
}
core_off
out=$(box 'fw-platform console ttyS0,38400n8 yes display 7')
echo "$out" | tail -1
check_has "it says when" "next reboot" "$out"
check_has "the command line changed, in the property" "console=ttyS0,38400n8 console=tty0" "$(box 'zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT')"
# Read under the lock every mount of an ESP takes, with the image's FAT options (A-1701, A-1702).
efi=$(box 'mkdir -p /tmp/e; flock /run/flintwall/esp.lock sh -c "mount -t vfat -o ro,iocharset=iso8859-1 /dev/sda1 /tmp/e; fw-platform efi-cmdline get /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI; fw-platform efi-cmdline get /tmp/e/EFI/BOOT/BOOTX64.EFI; umount /tmp/e"')
check_has "the boot menu's own command line changed" "console=ttyS0,38400n8 console=tty0 zbm.timeout=7" "$efi"
check "as it did in the fallback copy" 2 "$(echo "$efi" | grep -c 'zbm.timeout=7')"
check "nothing has changed yet: the running speed" 115200 "$(box 'stty -F /dev/ttyS0 speed')"
reboot_box "console changed"
sleep 14
screenshot menu-primary-display
if serial_since | grep -aq 'Booting zroot/ROOT'; then fail "the menu's countdown is still on serial"; else pass "the menu has left serial, once display is primary"; fi
wait_ssh 120 || fail "no SSH after changing the consoles"
wait_settled
check_has "the kernel took the new command line" "console=ttyS0,38400n8 console=tty0" "$(box cat /proc/cmdline)"
check "the serial port is at the new speed" 38400 "$(box 'stty -F /dev/ttyS0 speed')"
check_has "the login on serial is at the new speed" "38400 ttyS0" "$(box "ps -o args | grep '[g]etty-loop '")"

note "serial off: only the display has a login. The command line decides, and no image changes"
core_off
# And it's made while the ESP is held read-only for 6 s under the boot partitions' lock, as the core's
# check (fw-platform esp-status) holds it: the console's read-write mount waits for it, where it
# used to fail with "Resource busy" and change nothing (the OS gate on master, A-1702).
box 'mkdir -p /run/flintwall/esp-chk-sda; flock /run/flintwall/esp.lock sh -c "mount -t vfat -o ro,nodev,nosuid,noexec,iocharset=iso8859-1 /dev/sda1 /run/flintwall/esp-chk-sda; sleep 6; umount /run/flintwall/esp-chk-sda" >/dev/null 2>&1 </dev/null &'
sleep 1
check "control: the ESP is held read-only while the console command runs" 1 "$(box "grep -c ' /run/flintwall/esp-chk-sda vfat ro,' /proc/mounts")"
t0=$(date +%s)
out=$(box 'fw-platform console none yes display 5' 2>&1)
rc=$?
waited=$(($(date +%s) - t0))
echo "$out" | tail -2
check "the console command succeeds while the ESP is held" 0 "$rc"
check_hasnt "and doesn't fail on the held mount" "Resource busy" "$out"
[ "$waited" -ge 3 ] && pass "it waited for the holder: ${waited} s" || fail "it didn't wait for the holder (${waited} s): the lock isn't taken"
check "control: the holder has let go" 0 "$(box "grep -c ' /run/flintwall/esp-chk-sda ' /proc/mounts")"
reboot_box "serial off"
wait_ssh 120 || fail "no SSH with serial off"
wait_settled
check_hasnt "no serial on the command line" ttyS0 "$(box cat /proc/cmdline)"
check "one login prompt" 1 "$(box "ps -o args | grep -c '[g]etty-loop '")"
check_has "and it's the display's" "tty1" "$(box "ps -o args | grep '[g]etty-loop '")"

note "no local console at all is refused"
if out=$(box 'fw-platform console none no display 5' 2>&1); then fail "both consoles off was accepted"; else check_has "both consoles off is refused" "no local console" "$out"; fi
if out=$(box 'fw-platform console ttyS0,12345 yes serial 5' 2>&1); then fail "a bad speed was accepted"; else pass "a bad speed is refused: $out"; fi

note "back as it was, made ten times while the core's own check runs over and over (A-1702)"
core_off
box 'for i in $(seq 1 200); do fw-platform esp-status >/dev/null 2>&1; done </dev/null >/dev/null 2>&1 & echo $! >/tmp/esp-loop.pid'
ok=0 busy=0
for i in 1 2 3 4 5 6 7 8 9 10; do
	if out=$(box 'fw-platform console ttyS0,115200n8 yes serial 5' 2>&1); then ok=$((ok + 1)); else echo "$out" | tail -1; fi
	case $out in *"Resource busy"*) busy=$((busy + 1)) ;; esac
done
check "control: the check was still running throughout" 1 "$(box 'kill -0 $(cat /tmp/esp-loop.pid) 2>/dev/null && echo 1 || echo 0')"
box 'kill $(cat /tmp/esp-loop.pid) 2>/dev/null; rm -f /tmp/esp-loop.pid; sleep 2'
check "every one of ten console commands succeeds beside the check" 10 "$ok"
check "none failed on a held mount" 0 "$busy"
reboot_box "consoles restored"
wait_ssh 120 || fail "no SSH after restoring"
wait_settled
check "two login prompts again" 2 "$(box "ps -o args | grep -c '[g]etty-loop '")"
check "speed restored" 115200 "$(box 'stty -F /dev/ttyS0 speed')"

note "not tested here: safe mode's timer on serial, which the CLI's own tests cover"
results

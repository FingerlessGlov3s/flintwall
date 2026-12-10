#!/bin/sh
# T-OS-2 on the box, and M1's exit: boots to a login with nothing else running. Then a failed service
# can't stop networking and SSH, which is what makes a box with no console safe to reboot.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box

BE=zroot/ROOT/fw-$IMG_VERSION
# The whole list, written by hand. sh and the ps and sort it runs are this test's own. sshd is PAM's
# build, its sessions included. flint-auth is each console's login program (A-125). zpool is the core's
# watch on the pool's events. flintwall-logd's worker runs as /proc/self/exe, so it's named by its file.
# flintwall-connlog is the core's connection log (A-765). zed is the ZFS fault agents, run with no
# zedlets (A-1499). flintwall-web is the web service, which the first config's management zone names and
# which serves once the box CA has made the management certificate, from the first boot (A-1956).
ALLOWED="flint-auth
flintwalld
flintwall-connlog
zpool
getty
getty-loop
init
sh
sshd
sshd-session
supervise-daemon
flintwall-logd
unbound
watchdog
zed
flintwall-web"

userland() {
	box "ps -o comm= -e 2>/dev/null || ps -o comm" | grep -v '^\[' | sed 's/^\[\(.*\)\]$/\1/' | sort -u
}
# Kernel threads have no command line, and everything else does.
processes() {
	box 'for p in /proc/[0-9]*; do c=$(tr "\0" " " <$p/cmdline 2>/dev/null); [ -n "$c" ] || continue; set -- $c; b=${1##*/}; case "$b" in sshd:* | sshd-session:* | sshd.pam | sshd.pam:* | sshd-session.pam | sshd-session.pam:*) b=sshd;; exe) b=$(readlink $p/exe); b=${b##*/};; esac; echo "$b"; done' | sed 's/:$//' | grep -vE '^(ps|sort|tr|cat)$' | sort -u
}
extras() { processes | grep -vxF "$ALLOWED"; }

note "what's running, against the list"
processes | tr '\n' ' '
echo
# The sample is taken once the default runlevel is up, and retried for a bounded time: OpenRC's own
# openrc and openrc-run processes are still around for a moment after the last service starts (a
# sample caught them once, 'openrc openrc-run'). Something that stays is not tolerated: after 60 s
# whatever is left fails the check, and is printed.
wait_settled
_t=$(date +%s)
got=$(extras | tr '\n' ' ')
while [ -n "$got" ] && [ $(($(date +%s) - _t)) -lt 60 ]; do
	note "still running that isn't on the list: $got"
	sleep 3
	got=$(extras | tr '\n' ' ')
done
check "nothing else is running" "" "$got"
box 'nohup sleep 30 >/dev/null 2>&1 &'
check "control: the check sees something extra" sleep "$(extras | tr '\n' ' ' | tr -d ' ')"
box 'pkill sleep; true'
for d in kea-dhcp4 kea-dhcp6 radvd chronyd snmpd crond dhcpcd keepalived bird conntrackd pppd smartd acpid; do
	if box "pidof $d" >/dev/null 2>&1; then fail "$d is running"; fi
done
pass "no optional daemon is running"
# /ip/dns is the core's, and on a fresh box, with no servers, it starts nothing (A-252). Alpine's own
# service for unbound is out of the image, so nothing else can start one.
if box 'pidof unbound' >/dev/null 2>&1; then
	check_has "unbound is the core's, from its directory" "/var/lib/flintwall/dns" "$(box 'tr "\0" " " </proc/$(pidof unbound)/cmdline')"
else
	pass "no unbound on a fresh box, which has no DNS servers"
fi
check "Alpine's service for unbound isn't in the image" 1 "$(box 'test -e /etc/init.d/unbound; echo $?')"
args=$(box 'tr "\0" " " </proc/$(pidof flintwalld)/cmdline')
check_hasnt "the core has its firewall on" no-firewall "$args"
note "A-89: the shipped daemon has no way to run without its firewall"
bin=$(box 'command -v flintwalld')
check "the flag's name isn't in the shipped binary" 0 "$(box "grep -c no-firewall $bin")"
if [ "$(box "grep -c first-config $bin")" -gt 0 ]; then pass "control: a flag it has is found the same way"; else fail "control: the search finds no flag at all, so it reads nothing"; fi
out=$(box "rm -rf /tmp/nofw; mkdir /tmp/nofw; $bin --no-firewall --root /tmp/nofw/root --socket /tmp/nofw/api.sock --hostname-file /tmp/nofw/hostname --key-file /tmp/nofw/master.key --iproute-dir /tmp/nofw/ipr --ip-database-dir /tmp/nofw/db 2>&1; echo exit=\$?")
check_has "asked to, it refuses the flag" "flag provided but not defined: -no-firewall" "$out"
check_hasnt "and exits with an error" "exit=0" "$out"
check "and makes nothing" "" "$(box 'ls -A /tmp/nofw; rm -rf /tmp/nofw')"
check "and nothing says anything is wrong" "" "$(box /usr/libexec/flintwall/core-state)"
check "only sshd and the web service listen beyond loopback: TCP" "*:22 *:443 [::]:22 [::]:443" "$(box "ss -H -ltn | awk '{ print \$4 }' | grep -vE '^(127\\.0\\.0\\.1|\\[::1\\]):' | sort | tr '\n' ' '" | sed 's/ $//; s/0.0.0.0:22/*:22/; s/0.0.0.0:443/*:443/')"
check "and nothing on UDP beyond loopback" "" "$(box "ss -H -lun | awk '{ print \$4 }' | grep -vE '^(127\\.0\\.0\\.1|\\[::1\\]):' | tr '\n' ' '")"
check "on loopback, nothing but the box's own resolver" "" "$(box "ss -H -ltun | awk '{ print \$5 }' | grep -E '^(127\\.0\\.0\\.1|\\[::1\\]):' | grep -v ':53\$' | tr '\n' ' '")"
check "forwarding is off, IPv4" 0 "$(box cat /proc/sys/net/ipv4/ip_forward)"
check "forwarding is off, IPv6" 0 "$(box cat /proc/sys/net/ipv6/conf/all/forwarding)"

note "T-OS-2: the package list on the box, against the repo's"
box cat /usr/share/flintwall/packages >"$WORK/packages.box"
if diff -u "$WORK/image/packages.manifest" "$WORK/packages.box"; then pass "the package list matches the manifest, $(wc -l <"$WORK/packages.box") packages"; else fail "the package list differs"; fi
for tool in apk mkinitfs lddtree scanelf python python3 perl gcc cc make go node ruby; do
	if box "command -v $tool" >/dev/null 2>&1; then fail "$tool is on the box"; else pass "$tool isn't on the box"; fi
done
for f in /lib/apk /etc/apk /var/cache/apk /etc/mkinitfs /usr/share/mkinitfs /boot/intel-ucode.img /boot/amd-ucode.img /boot/System.map-6.18.60-0-lts; do
	if box "test -e $f"; then fail "$f is in the image"; else pass "$f isn't in the image"; fi
done
for tool in sgdisk mkfs.vfat zpool zfs efibootmgr nft ip ss tc wg conntrack tcpdump ethtool smartctl bash fw-platform flintwalld flint flintwall-logd; do
	if box "command -v $tool" >/dev/null 2>&1; then :; else fail "control: $tool should be there, and isn't"; fi
done
pass "control: the tools the image should have are there"

note "A-765: the connection log's helper, as flintconn, with no capabilities"
cl=$(box 'pidof flintwall-connlog')
case "$cl" in
'' | *' '*) fail "not one flintwall-connlog: '$cl'. $(box 'grep -a "connection log helper" /var/log/flintwalld.log | tail -3' | cut -c1-300)" ;;
*) pass "flintwall-connlog runs, pid $cl" ;;
esac
cap() { box "sed -n 's/^$1:[[:space:]]*//p' /proc/$2/status"; }
check "as flintconn" flintconn "$(box "stat -c %U /proc/$cl")"
check "with no effective capabilities" 0000000000000000 "$(cap CapEff "$cl")"
check "none permitted" 0000000000000000 "$(cap CapPrm "$cl")"
check "none ambient" 0000000000000000 "$(cap CapAmb "$cl")"
check "and no_new_privs" 1 "$(cap NoNewPrivs "$cl")"
check_hasnt "control: the core has capabilities, so the reading means something" 0000000000000000 "$(cap CapEff "$(box 'pidof flintwalld')")"
check "its parent is the core" "$(box 'pidof flintwalld')" "$(box "sed -n 's/^PPid:[[:space:]]*//p' /proc/$cl/status")"
check "its binary is root's, and only root's to change" "root 755" "$(box 'stat -c "%U %a" /usr/libexec/flintwall/flintwall-connlog')"
check "logd's socket for it is root's and its group's" "root flintconn 660" "$(box 'stat -c "%U %G %a" /run/flintwall/logd-connlog.sock')"
check "logd's own socket is still root's alone" "root root 600" "$(box 'stat -c "%U %G %a" /run/flintwall/logd.sock')"
stats() { box 'flint /firewall/connection-log stats 2>&1'; }
num() { stats | sed -n "s/^ *$1[:=] *\([0-9]*\).*/\1/p" | head -1; }
echo "the helper's status, as the CLI prints it:"; stats | head -12
check "status says the helper runs" running "$(stats | sed -n 's/^ *helper-state[:=] *//p' | head -1)"
check "status says it's the engine" rust "$(stats | sed -n 's/^ *engine[:=] *//p' | head -1)"
before=$(num helper-restarts)
note "a helper killed is started again, counted, and an alert until it has run for a minute"
box "kill -9 $cl"
_t=$(date +%s)
until { new=$(box 'pidof flintwall-connlog') && [ -n "$new" ] && [ "$new" != "$cl" ]; } || [ $(($(date +%s) - _t)) -gt 15 ]; do sleep 1; done
[ -n "$new" ] && [ "$new" != "$cl" ] && pass "a new helper, pid $new, in $(($(date +%s) - _t)) s" || fail "no new helper after 15 s: $(box 'grep -a "connection log helper" /var/log/flintwalld.log | tail -3' | cut -c1-300)"
check "status counts the restart" "$((${before:-0} + 1))" "$(num helper-restarts)"
check_has "and says why" "signal: killed" "$(stats | grep helper-last-exit)"
check_has "the core says it, as an alert" "connection log helper" "$(box 'grep -a "connection log helper" /var/log/flintwalld.log | tail -2')"
check "and the new one is flintconn too" flintconn "$(box "stat -c %U /proc/$new")"

note "A-434, A-801: flintwall-logd, its parent as flintlog with CAP_NET_ADMIN alone, its worker with none"
# Both are /usr/sbin/flintwall-logd: the worker is the parent's own binary started again.
lpids=$(box 'for p in /proc/[0-9]*; do [ "$(readlink $p/exe 2>/dev/null)" = /usr/sbin/flintwall-logd ] && echo ${p#/proc/}; done' | tr '
' ' ')
lparent= lworker=
for p in $lpids; do
	pp=$(cap PPid "$p")
	case " $lpids " in *" $pp "*) lworker=$p ;; *) lparent=$p ;; esac
done
if [ -n "$lparent" ] && [ -n "$lworker" ] && [ "$(echo $lpids | wc -w)" -eq 2 ]; then pass "a parent, pid $lparent, and its worker, pid $lworker"; else fail "not one parent and one worker: '$lpids'. $(box 'tail -3 /var/log/flintwall-logd.log' | cut -c1-300)"; fi
check "the parent is flintlog" flintlog "$(box "stat -c %U /proc/$lparent")"
check "with CAP_NET_ADMIN effective, alone" 0000000000001000 "$(cap CapEff "$lparent")"
check "and permitted, alone" 0000000000001000 "$(cap CapPrm "$lparent")"
check "and nothing more it could ever gain" 0000000000001000 "$(cap CapBnd "$lparent")"
check "the worker is flintlog" flintlog "$(box "stat -c %U /proc/$lworker")"
check "with no effective capabilities" 0000000000000000 "$(cap CapEff "$lworker")"
check "none permitted" 0000000000000000 "$(cap CapPrm "$lworker")"
check "none ambient" 0000000000000000 "$(cap CapAmb "$lworker")"
check "and no_new_privs" 1 "$(cap NoNewPrivs "$lworker")"
check "its binary is root's, and only root's to change" "root 755" "$(box 'stat -c "%U %a" /usr/sbin/flintwall-logd')"
# Read by strings: busybox's grep matches a line only up to its first NUL, and the loader's name in
# an ELF file comes after NULs on its "line", so grep found it in no binary at all, dynamic ones
# included (the control below, on the 2026-11-12 image).
check "it's static: no dynamic loader named in it" 0 "$(box 'strings /usr/sbin/flintwall-logd | grep -c ld-musl')"
dyn=$(box 'for f in /usr/sbin/sshd.pam /bin/busybox /usr/sbin/nft /usr/sbin/zfs; do strings $f | grep -q ld-musl && echo $f; done' | tr '
' ' ')
if [ -n "$dyn" ]; then pass "control: the packages' dynamic binaries name it, so the search reads something: $dyn"; else fail "control: no packaged binary names the loader, so the search reads nothing"; fi
check "/dev/log is anyone's to write" "root 666" "$(box 'stat -L -c "%U %a" /dev/log')"
m="os04-$(date +%s)"
box "logger -t os04 $m"
_t=$(date +%s)
until box "grep -q $m /var/log/flintwall/log" || [ $(($(date +%s) - _t)) -gt 5 ]; do sleep 1; done
check_has "a line on /dev/log reaches the disk action through the worker" "$m" "$(box "grep $m /var/log/flintwall/log | tail -1")"

note "the core's firewall denies, and the control shows the path works"
# From the Proxmox host, on the management network. nc listening on the box answers with a token.
box 'nc -l -p 5555 -e /bin/echo token-from-box >/dev/null 2>&1 &'
sleep 1
got=$(timeout 3 nc -w 2 "$BOX" 5555 </dev/null 2>/dev/null)
check "TCP to another port is dropped" "" "$got"
box 'pkill nc; true'
check "ping on the management port is allowed" 0 "$(ping -c 1 -W 2 "$BOX" >/dev/null 2>&1; echo $?)"
box 'nft list table inet flintwall' >"$WORK/nft-core.txt" && pass "the core's table is loaded" || fail "no table from the core"
if box 'nft list table inet flintwall_bootstrap' >/dev/null 2>&1; then fail "the fixed table is still there"; else pass "and the fixed one is gone"; fi
box 'rc-service flintwalld stop >/dev/null 2>&1; nft delete table inet flintwall; nc -l -p 5555 -e /bin/echo token-from-box >/dev/null 2>&1 &'
sleep 1
check "control: with the table gone, that same probe gets the token" token-from-box "$(timeout 3 nc -w 2 "$BOX" 5555 </dev/null 2>/dev/null)"
box 'pkill nc; rc-service flintwalld start >/dev/null 2>&1; true'
sleep 2
check "and the core puts it back" 0 "$(box 'nft list table inet flintwall >/dev/null 2>&1; echo $?')"

with_root_writable() {
	box "zfs set readonly=off $BE; mount -o remount,rw /; $1; mount -o remount,ro /; zfs set readonly=on $BE"
}

note "A-122: a boot shows no warnings, on the console from the reboot to the login prompt, or in its logs"
# Services in a runlevel that didn't start. OpenRC clears its failed marks once the runlevel is done,
# so what's left to read is which have no started mark.
not_started() { box 'for s in /etc/runlevels/sysinit/* /etc/runlevels/boot/* /etc/runlevels/default/*; do s=${s##*/}; [ -e /run/openrc/started/$s ] || echo $s; done' | tr '\n' ' ' | sed 's/ $//'; }
reboot_box "a clean boot, for warnings"
wait_ssh 120 || fail "no SSH after a clean reboot"
wait_settled
serial_wait 'login:' 30 >/dev/null || fail "no login prompt on serial"
serial_since >"$WORK/boot-console.txt"
check_has "control: the capture is the whole boot, from the shutdown" "Restarting system" "$(cat "$WORK/boot-console.txt")"
check_has "control: through the boot menu" "Booting /boot/vmlinuz-lts" "$(cat "$WORK/boot-console.txt")"
check_has "control: to the login prompt" "login:" "$(cat "$WORK/boot-console.txt")"
check "the console shows no warnings" "" "$(boot_warnings <"$WORK/boot-console.txt")"
check "the kernel's log has none at warning or worse" "" "$(kernel_warnings)"
check_has "control: that read sees warnings, and only the allowed ones are left out" "taints kernel" "$(box 'dmesg -r' | grep -aE '^<[0-4]>')"
log=$(boot_log_now)
check_has "control: the boot log has this boot's lines" "management port" "$log"
check "and none of them is an alarm" "" "$(echo "$log" | grep -a ALARM)"
check "the boot-running mark is this boot's, with no count" 0 "$(box 'cut -d" " -f1 /var/lib/flintwall/boot-running')"
check "and every service in a runlevel started" "" "$(not_started)"

note "a service that fails, ordered ahead of the network"
with_root_writable 'cat >/etc/init.d/fw-testfail <<"EOF"
#!/sbin/openrc-run
depend() { before fw-net sshd fw-modules; }
start() { ewarn "/ is not writable; unable to clean up underlying /run"; eerror "this service always fails"; return 1; }
EOF
chmod +x /etc/init.d/fw-testfail; ln -s /etc/init.d/fw-testfail /etc/runlevels/boot/fw-testfail'
reboot_box "a failing service"
wait_ssh 120 && pass "SSH is up with a failed service in boot" || fail "no SSH with a failed service in boot"
serial_since | grep -aq 'this service always fails' && pass "control: the service did run and fail" || fail "control: the service didn't run"
wait_settled
found=$(serial_since | boot_warnings)
check_has "control: the warnings check finds A-122's warning, planted" "unable to clean up underlying /run" "$found"
check_has "and OpenRC's error for the service" "fw-testfail failed to start" "$found"
check "control: that check finds the one that failed" fw-testfail "$(not_started)"
box 'rc-status boot | grep -E "fw-testfail|fw-net|sshd"' | cut -c1-70
with_root_writable 'rm -f /etc/runlevels/boot/fw-testfail /etc/init.d/fw-testfail'

note "the core failing to start: networking and SSH don't wait for it, the fixed table stays, and it's loud"
with_root_writable 'echo command_args=--root=/nonexistent/place >/etc/conf.d/flintwalld'
reboot_box "the core fails"
wait_ssh 120 && pass "SSH is up with the core failing" || fail "no SSH with the core failing"
if t=$(serial_wait 'login:' 60); then pass "and the console has a login, $t s after SSH, without waiting out the core"; else fail "no console login with the core failing"; fi
if serial_wait 'ALARM: the core stopped' 60 >/dev/null; then pass "the console was told it stopped"; else fail "the console wasn't told"; fi
if serial_wait 'ALARM: The fixed bootstrap firewall is in force' 90 >/dev/null; then pass "and what that leaves in force"; else fail "the console wasn't told what's in force"; fi
_t=$(date +%s)
while box 'pidof flintwalld' >/dev/null && [ $(($(date +%s) - _t)) -lt 60 ]; do sleep 2; done
if box 'pidof flintwalld' >/dev/null; then fail "flintwalld is alive, so this didn't test it: $(box 'tail -2 /var/log/flintwalld.log' | cut -c1-120)"; else pass "control: the core really isn't running"; fi
check "only the fixed table is in force" "table inet flintwall_bootstrap" "$(box 'nft list tables')"
check "forwarding is off" 0 "$(box cat /proc/sys/net/ipv4/ip_forward)"
check_has "a login hears about it" "FLINTWALL ALARM" "$(box 'sh -l -c true')"
check_has "control: the boot log's alarm is found the same way as above" "ALARM: the core stopped" "$(boot_log_now)"
# A-300: sshd kept the config the core last wrote, so root's key still logs in, which is how every
# check above read the box. The console's way in with the core down is the CLI's rescue set (A-125).
check "root's key logs in with the core down, as sshd kept its config" "$(box 'cat /var/lib/flintwall/ssh/sshd_config | sha256sum')" "$(box 'tr "\0" "\n" </proc/$(cat /run/sshd.pid)/cmdline | grep -q /var/lib/flintwall/ssh/sshd_config && sha256sum </var/lib/flintwall/ssh/sshd_config')"
if serial_root "$(test_password)" "console, the core down"; then pass "with the core down, admin's console login offers the rescue set, and its shell is root (A-125)"; else fail "no rescue shell on the console with the core down"; fi
check_has "the CLI said the core isn't answering" "The core isn't answering" "$(serial_since)"
serial_root_exit
check_has "and the rescue shell was logged" "rescue shell for $ADMIN" "$(box 'tail -1 /var/lib/flintwall/login/rescue.log')"
with_root_writable 'rm -f /etc/conf.d/flintwalld'

note "a state dataset that won't mount: a throwaway host key, an alarm, and sshd still up"
# The login cache, the accounts and sshd's own config are on the state dataset (A-125, A-300), so with
# none, nothing logs in, over SSH or on a console: the boot menu's recovery shell is the way back
# (A-454), which is how this test puts it right. What can be read is from outside, and the console.
key1=$(box 'ssh-keygen -l -f /var/lib/flintwall/ssh/ssh_host_ed25519_key.pub' | cut -d' ' -f2)
hostkey() { ssh-keyscan -t ed25519 "$BOX" 2>/dev/null | awk '{ print $3 }' | base64 -d 2>/dev/null | sha256sum | cut -c1-16; }
scan1=$(hostkey)
# -u: unset it for the next boot. It's in use now, with metrics mounted inside it.
box 'zfs set -u canmount=off zroot/data/state' && pass "control: the property is set for the next boot" || fail "control: couldn't set canmount"
reboot_box "no state dataset"
_t=$(date +%s)
until [ -n "$(hostkey)" ] || [ $(($(date +%s) - _t)) -gt 120 ]; do sleep 2; done
scan2=$(hostkey)
[ -n "$scan2" ] && pass "sshd is up with no state dataset" || fail "no sshd with no state dataset"
[ -n "$scan1" ] && [ "$scan1" != "$scan2" ] && pass "with a throwaway host key, as it must be" || fail "host key: '$scan1' then '$scan2'"
serial_wait 'login:' 60 >/dev/null
serial_since | grep -aq 'ALARM: the state dataset is not mounted' && pass "the alarm reached the console" || fail "no alarm on the console"
if box true 2>/dev/null; then fail "root logged in with no state dataset, from where?"; else pass "root has no login with no state dataset, as root-login's config is on it"; fi
gap "with no state dataset nothing logs in, over SSH or on a console, as the login cache and sshd's config are on it (A-125, A-300). The boot menu's recovery shell is the way in"
serial_mark "console, no state dataset"
serial_login "$(test_password)"
if serial_wait "login cache can.t be read|Login incorrect" 20 >/dev/null; then pass "the console says it can't log anyone in"; else fail "the console said nothing about the login cache"; fi
zbm_recovery 'zfs set canmount=on zroot/data/state' && pass "the boot menu's recovery shell put it right" || fail "the recovery shell couldn't set canmount"
check_has "the recovery shell says it returns to the Flintwall boot menu (A-840)" "to return to the Flintwall boot menu" "$(serial_since | grep -a 'to return to')"
check_has "and its prompt is Flintwall's" "flintwall-recovery " "$(serial_since | grep -a 'flintwall-recovery' | head -n 1)"
check_hasnt "and not upstream's" "zfsbootmenu ~ >" "$(serial_since)"
wait_ssh 120 || fail "no SSH after restoring"
wait_settled
check "the state dataset is mounted again" 0 "$(box 'mountpoint -q /var/lib/flintwall; echo $?')"
check "the old host key is back" "$key1" "$(box 'ssh-keygen -l -f /run/flintwall/ssh/ssh_host_ed25519_key' | cut -d' ' -f2)"

# A bootstrap firewall that won't load starts no interface at all (A-73): test 17.

note "a boot that ended with no shutdown says so on the next"
if [ -z "${REAL_BOX:-}" ]; then
	reboot_box "clean reboot, as the control"
	wait_ssh 120 || fail "no SSH"
	if box "grep -a 'ended with no shutdown' /var/log/flintwall-boot.log | tail -1 | grep -q \"\$(date -u +%FT%H)\"" && serial_since | grep -aq 'ended with no shutdown'; then fail "control: a clean reboot raised the alarm"; else pass "control: a clean reboot doesn't"; fi
	serial_mark "power cut"
	expect_new_boot
	qm reset "$VMID"
	wait_ssh 120 || fail "no SSH after a power cut"
	check_has "a power cut does, on the console" "the last boot ended with no shutdown" "$(serial_since)"
	check_has "with the count" "1 in a row" "$(serial_since | grep -a 'ended with no shutdown')"
	serial_mark "a second power cut"
	expect_new_boot
	qm reset "$VMID"
	wait_ssh 120 || fail "no SSH after a second power cut"
	check_has "and the count rises, which is what a loop looks like" "2 in a row" "$(serial_since | grep -a 'ended with no shutdown')"
	box 'rm -f /var/lib/flintwall/boot-running'
	reboot_box "clean again"
	wait_ssh 120 || fail "no SSH"
fi

note "a management port that isn't there: an alarm, a login on the console, and the config's own management rows"
# A fresh install keeps the port's address and default routes as rows of the config (management-from=config, A-121 to
# A-5135), so a boot record that names a port that is not there does not take the network away: the core applies the
# rows on the real port. The test's old expectation (no SSH) is the boot-only case, which is test 74's: management-from=boot
# keeps the installer's record and nothing else. The alarm and the console login do not depend on the network.
PW=$(test_password)
box "cp /config/bootstrap/net.conf /config/bootstrap/net.conf.good; sed -i 's/^MGMT_PORT=.*/MGMT_PORT=mac:02:00:00:00:00:99/' /config/bootstrap/net.conf"
reboot_box "wrong port"
if serial_wait 'ALARM: management port' 120 >/dev/null; then pass "the alarm reached the console"; else fail "no alarm on the console"; fi
if serial_wait 'login:' 90 >/dev/null; then pass "a login prompt came up regardless"; else fail "no login prompt"; fi
if wait_ssh 120; then
	pass "control: SSH answers, through the config's own management rows, with the boot record naming a port that is not there"
	check "the config says where the address comes from: management-from is config" config "$(box 'flint /ip/settings get management-from 2>&1' | tr -d '\r' | head -1)"
	check_has "the address is on the real port, from the row" "inet 10.90.0.11/24" "$(box 'ip -4 addr show dev eth0' | tr -d '\r')"
	check "the boot's own default (protocol 243) was never set, as its port was missing" 0 "$(box 'ip -4 route show default' | grep -c 'proto 243\|flintwall-boot')"
	check_has "and the default is the config's" "proto static" "$(box 'ip -4 route show default' | tr -d '\r')"
else
	fail "control: SSH did not answer with the config's management rows and a missing boot port"
fi
serial_root "$PW" "console repair" || fail "no root shell on serial, through admin's CLI and /system/shell"
serial_send 'cp /config/bootstrap/net.conf.good /config/bootstrap/net.conf; /usr/libexec/flintwall/net-apply /config/bootstrap/net.conf; echo REPAIR$((40+2))\r'
if serial_wait 'REPAIR42' 30 >/dev/null; then pass "logged in on serial as admin, and ran a repair in /system/shell"; else fail "the serial console didn't take a login"; fi
wait_ssh 30 && pass "back on the network" || fail "no SSH after the repair"
check_hasnt "the repaired boot record names the real port again" "mac:02:00:00:00:00:99" "$(box 'cat /config/bootstrap/net.conf' | tr -d '\r')"
box 'rm -f /config/bootstrap/net.conf.good'
serial_root_exit
reboot_box "back to normal"
wait_ssh 120 || fail "no SSH at the end"
results

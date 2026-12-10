#!/bin/sh
# D-77, T-LOGIN-1 and A-131 on the image as shipped, on IPv4 and IPv6: who logs in, where, and how.
# From M6 root has no login over SSH or on a console (A-300, A-125), and the first config's first user,
# admin, is who logs in, landing in the CLI (A-460), with the installer's password (A-460) and any keys
# it was given. The right password is what shows a refusal isn't just SSH being down.
#
# The management port is the box's second port, on the private bridge, with both families. The other
# port, on the lab bridge, is brought up by hand, as nothing brings it up by itself.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

MGMT4=10.92.0.11
MGMT6=2001:db8:92::11
OTHER4=10.90.0.11
BOX=$MGMT4
PW=$(test_password)
WRONG=not-$(test_password)
NAME=fw-login

answer() {
	cat <<EOF
answer-version=1
action=install
wipe=yes
on-success=poweroff
disks=/dev/sda
hostname=$NAME
serial=ttyS0,115200n8
mgmt-port=mac:$(mac_of net1)
mgmt-ipv4=$MGMT4/24
mgmt-ipv6=$MGMT6/64
EOF
	for line in "$@"; do echo "$line"; done
}
install_with() {
	answer "$@" >"$WORK/answer.conf"
	install_box "$WORK/answer.conf" "login" || results
	to_real_boot_order
	cold_boot "first boot"
}
# Waits for sshd on the management port, whatever will log in to it.
wait_port() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 120 ]; do
		timeout 3 bash -c "exec 3<>/dev/tcp/$MGMT4/22 && head -c 3 <&3" 2>/dev/null | grep -q SSH && return 0
		sleep 1
	done
	return 1
}
# The bridge learns the box's IPv6 address a little after IPv4 works.
wait_port6() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 60 ]; do
		timeout 3 bash -c "exec 3<>/dev/tcp/$MGMT6/22 && head -c 3 <&3" 2>/dev/null | grep -q SSH && return 0
		sleep 1
	done
	return 1
}
with_key() { ssh $SSH_OPTS "$ADMIN@$1" "$2"; }
# What a login runs: a CLI command, as admin's shell is the CLI. It prints the box's name.
token() { echo "/system/identity get name"; }

# refused <what> <address> <password>: the attempt must reach sshd, and sshd must say no.
# OpenSSH's own penalties shut a source out once failures add up, so each attempt waits them out.
refused() {
	sleep 6
	if out=$(pw_ssh "$2" "$3" "$(token)" 2>&1) || [ "$out" = "$NAME" ]; then
		fail "$1: logged in"
	else
		pass "$1: refused"
	fi
	case "$out" in
	*"Permission denied"*) pass "$1: by sshd, not by a dead connection" ;;
	*) fail "$1: not refused by sshd: $out" ;;
	esac
}
logs_in() {
	sleep 6
	if out=$(pw_ssh "$2" "$3" "$(token)" 2>&1) && [ "$out" = "$NAME" ]; then
		pass "$1: logged in, and the CLI ran a command"
	else
		fail "$1: $out"
	fi
}
# ssh_set <CLI lines...>: a change through admin's CLI, by key, with the confirm A-128 asks for.
ssh_set() {
	{
		for l in "$@"; do echo "$l"; done
		echo '/commit confirm=5m message="test 11"'
		echo '/confirm'
	} | with_key "$MGMT4" '' >/dev/null 2>&1
}

note "a fresh install with a password and no key: admin logs in with the installer's password, root doesn't (A-460)"
install_with "admin-password-hash=$(test_password_hash)"
wait_port && wait_port6 && pass "sshd is up on both families" || {
	fail "no sshd on the management port"
	results
}
# The core commits the first config, with admin in it, a little after sshd is up. Spaced, as each
# refusal before then adds to sshd's penalty for this source (A-186).
_t=$(date +%s)
until [ "$(pw_ssh "$MGMT4" "$PW" "$(token)" 2>/dev/null)" = "$NAME" ] || [ $(($(date +%s) - _t)) -gt 180 ]; do sleep 10; done
logs_in "admin, with the installer's password, IPv4" "$MGMT4" "$PW"
logs_in "admin, with the installer's password, IPv6" "$MGMT6" "$PW"
refused "control: admin, with a wrong password, IPv4" "$MGMT4" "$WRONG"
PW_USER=root refused "root, with the installer's password, IPv4" "$MGMT4" "$PW"
PW_USER=root refused "root, with the installer's password, IPv6" "$MGMT6" "$PW"
if with_key "$MGMT4" true 2>/dev/null; then fail "a key got in, with none given"; else pass "and this host's key doesn't get in, as none was given"; fi
check_hasnt "nothing says the first config has no user" "the first config has no user" "$(serial_since)"
serial_mark "console, root"
serial_send '\r'
serial_wait 'login:' 20 >/dev/null || fail "no login prompt"
serial_send 'root\r'
serial_wait 'Password:' 10 >/dev/null || fail "no password prompt"
serial_send "$PW\r"
if serial_wait 'Login incorrect|root doesn.t log in here' 15 >/dev/null; then pass "the console refuses root, with the installer's password"; else fail "the console took root"; fi
serial_mark "console, admin"
sleep 3
serial_login "$PW"
if serial_wait "\\[$ADMIN@$NAME\\] >" 20 >/dev/null; then pass "control: the console takes admin with the installer's password, into the CLI"; else fail "the console refused admin with the installer's password"; fi
# T-LOGIN-7: the console's terminal is taken back from the last user before the next prompt. It is
# read from the box (admin's one-shot shell command over SSH, IPv4 and IPv6), not from the console. The
# first read is the control: while admin is on the console the terminal is admin's, so the later
# root:tty 0620 is a change, not what was always there.
tty_state() { pw_ssh "$1" "$PW" '/system/shell command="stat -c %u:%G:%a /dev/ttyS0"' 2>&1 | tr -d '\r' | tail -1; }
admin_uid=$(pw_ssh "$MGMT4" "$PW" '/system/shell command="id -u admin"' 2>&1 | tr -d '\r' | tail -1)
case "$admin_uid" in
'' | *[!0-9]* | 0) fail "admin's uid isn't a plain non-root number: '$admin_uid'" ;;
*) pass "admin's uid is $admin_uid" ;;
esac
in_session=$(tty_state "$MGMT4")
case "$in_session" in
"$admin_uid":*) pass "control: while admin is on the console the terminal is admin's: $in_session" ;;
*) fail "control: the terminal isn't admin's during the session: '$in_session' (admin is $admin_uid)" ;;
esac
# AUDIT-CODE-4 (A-1345): a /system/shell session on the console names its history file as the profile script
# does, and the file appears there, in the session's own home under /run/flintwall/shell, with what the
# session added. (A one-shot command= has no home and no history, so the interactive shell is the one to read.)
serial_mark "console, the shell's history"
serial_send '/system/shell\r'
serial_wait '[#$] *$' 15 >/dev/null
sleep 1
serial_send '\recho "HF=$HISTFILE"; history -s histmarker42; history -a; echo "FILE=$(cat "$HISTFILE" 2>&1)"; echo DONE$((40+2))\r'
if serial_wait 'DONE42' 15 >/dev/null; then pass "the shell on the console answered"; else fail "the shell on the console said nothing"; fi
hist=$(serial_since | tr -d '\r')
echo "$hist" | grep -a 'HF=\|FILE=' | tail -3
check_has "the shell's HISTFILE is .shell_history in its home under /run/flintwall/shell" "HF=/run/flintwall/shell/" "$hist"
check_has "and its name is .shell_history" "/.shell_history" "$hist"
check_hasnt "control: it is not .bash_history" "bash_history" "$(echo "$hist" | grep -a 'HF=')"
check_has "and the history file appeared, with what the session added" "FILE=histmarker42" "$hist"
serial_send 'exit\r'
sleep 2
serial_mark "console, logged out"
serial_send '/quit\r'
if serial_wait 'login:' 30 >/dev/null; then pass "after /quit the console asks for a login again"; else fail "no login prompt after /quit"; fi
check "after logout, at the next prompt, the terminal is root's, group tty, mode 0620 (IPv4)" "0:tty:620" "$(tty_state "$MGMT4")"
check "the same read over IPv6" "0:tty:620" "$(tty_state "$MGMT6")"
serial_mark "console, admin again"
serial_login "$PW"
if serial_wait "\[$ADMIN@$NAME\] >" 20 >/dev/null; then pass "a second login on the same console works"; else fail "the second console login failed"; fi
second=$(tty_state "$MGMT4")
case "$second" in
"$admin_uid":*) pass "and the terminal is admin's again during it: $second" ;;
*) fail "the terminal isn't admin's during the second session: '$second'" ;;
esac
serial_mark "console, logged out again"
serial_send '/quit\r'
serial_wait 'login:' 30 >/dev/null || fail "no login prompt after the second /quit"
check "and root:tty 0620 again after the second logout" "0:tty:620" "$(tty_state "$MGMT4")"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 20

note "A-131: there's no key-only install, as a console takes only a password"
answer "admin-ssh-key=$(pubkey)" >"$WORK/answer.conf"
answer_media <"$WORK/answer.conf"
blank_box
boot_installer "install: a key and no password"
if serial_wait 'flintwall-install: FAILED' 120 >/dev/null; then pass "the installer stopped"; else fail "the installer didn't stop on a key with no password"; fi
check_has "and says a password is needed" "admin-password-hash is required" "$(serial_since | grep -a 'flintwall-install: FAILED')"
check_hasnt "before touching the disk" "partitioning" "$(serial_since)"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 20

note "with a key: admin logs in to the CLI, and root has no login until it's turned on"
install_with "admin-password-hash=$(test_password_hash)" "admin-ssh-key=$(pubkey)"
wait_port && wait_port6 && pass "sshd is up on both families" || {
	fail "no sshd on the management port after the second install"
	results
}
if wait_admin 150; then pass "admin logs in with the installer's key"; else fail "admin doesn't log in with the key"; fi
check "and lands in the CLI, which runs the command, IPv4" "$NAME" "$(with_key "$MGMT4" "$(token)" 2>&1)"
check "IPv6" "$NAME" "$(with_key "$MGMT6" "$(token)" 2>&1)"
# -tt asks for a terminal with no terminal here: the key's options decide whether sshd gives one.
out=$( (sleep 5; printf '/quit\r'; sleep 2) | timeout 30 ssh -tt $SSH_OPTS "$ADMIN@$MGMT4" 2>&1 | tr -d '\r')
check_has "interactively, with a terminal: the CLI's prompt (A-466)" "[$ADMIN@$NAME] >" "$out"
check_hasnt "control: and no refusal of the terminal" "PTY allocation request failed" "$out"
check_hasnt "a shell's command isn't run" "uid=" "$(with_key "$MGMT4" 'id' 2>&1)"
if box true 2>/dev/null; then fail "root logs in by key before root-login is on"; else pass "root can't log in with the same key, as root-login=no"; fi
logs_in "the installer's password is admin's as well, with a key given, IPv4" "$MGMT4" "$PW"
root_login_on && pass "root's login turned on, through admin's CLI (A-300)" || results
check "root by key, IPv4" root "$(box 'id -un')"
check "root by key, IPv6" root "$(ssh $SSH_OPTS "root@$MGMT6" 'id -un')"
check "and its own shell, with stdin and a real exit status" "3 x" "$(echo x | box 'read v; (exit 3); echo $? $v')"
PW_USER=root refused "root by password, never, even with root-login on (A-412)" "$MGMT4" "$PW"
sleep 4 # a key login is held back from the audit for up to 3 s for sshd's line (A-413)
# The whole audit, not its last 20 lines: each record is a dozen lines of JSON, so the tail held the last
# two records, and the admin login and the refused root password after the root logins pushed them out.
check_has "every root login is audited" "login.root" "$(box 'flint audit')"
# sshd 10.x gives PAM's account stage no key, so the core reads the fingerprint from sshd's own log
# line (A-413). The fingerprint is computed here from the key, not read back from the box.
KEYFP=$(ssh-keygen -lf "$ROOT_KEY.pub" | awk '{ print $2 }')
sleep 8 # a key login is held back from the audit for up to 3 s for sshd's line
audit=$(box 'flint audit' 2>&1)
# The audit is JSON, a field to a line: each root login's own lines, with the detail beside the event.
rootdetail=$(echo "$audit" | grep -a -B6 -A6 '"event": "login.root"' | grep -a '"detail"')
echo "root logins in the audit:"; echo "$rootdetail"
check_has "root's login names the key sshd logged" "by key $KEYFP" "$rootdetail"
check_hasnt "and no root login is left as a key sshd didn't name" "which sshd didn't name" "$rootdetail"
ADMINFP=$(ssh-keygen -lf /root/.ssh/id_rsa.pub | awk '{ print $2 }')
logindetail=$(echo "$audit" | grep -a -B6 -A6 '"event": "login"' | grep -a '"detail"')
check_has "admin's key login in the audit names the key too" "by publickey $ADMINFP" "$logindetail"

note "admin's password, the installer's, on both families"
logs_in "control: the right password, IPv4" "$MGMT4" "$PW"
logs_in "control: the right password, IPv6" "$MGMT6" "$PW"
refused "a wrong password, IPv4" "$MGMT4" "$WRONG"
refused "a wrong password, IPv6" "$MGMT6" "$WRONG"
refused "no password, IPv4" "$MGMT4" ""
refused "no password, IPv6" "$MGMT6" ""
check_has "the log shows the failed attempts reached sshd" "Failed password" "$(box 'sleep 2; grep -a sshd /var/log/flintwall/log | tail -40')"
check_has "and the good ones" "Accepted password" "$(box 'sleep 2; grep -a sshd /var/log/flintwall/log | tail -40')"

note "five wrong guesses: sshd's penalty for the source, and the core's lockout for the user (A-124, A-186)"
sleep 6
# Spaced, so each one reaches PAM and is counted: in a burst, sshd's own penalty shuts the source out
# after a few, and the rest never reach the core's count at all.
for i in 1 2 3 4 5; do
	sleep 6
	pw_ssh "$MGMT4" "$WRONG" true >/dev/null 2>&1
done
out=$(pw_ssh "$MGMT4" "$PW" "$(token)" 2>&1)
check_hasnt "after five wrong guesses in a row, even the right password is shut out" "$NAME" "$out"
# sshd's penalty is on the source, root's key included, and ends by itself. The core's lockout is
# admin's, from that source, for lockout-duration, keys too. Root unlocks it, once sshd lets it in.
# root_back: waits up to 300 s for sshd to let this source in again, as root, after refusals here
# added to its penalty, which drops root's connections too. Prints how long it took.
root_back() {
	_t=$(date +%s)
	until box true 2>/dev/null || [ $(($(date +%s) - _t)) -gt 300 ]; do sleep 10; done
	echo $(($(date +%s) - _t))
	box true 2>/dev/null
}
if held=$(root_back); then pass "sshd lets this source in again after about $held s, so its penalty ends by itself"; else fail "this source is still shut out after 300 s"; fi
# The status's locked-until, read for this source: last-login-from names it too, so the address alone
# would pass with no lockout at all.
check_has "the core has admin locked out from this source" "10.92.0.1 until" "$(box 'flint status /system/user admin' 2>&1 | grep -a locked)"
key_try=$(with_key "$MGMT4" "$(token)" 2>&1)
check_hasnt "admin's key is refused while it lasts (A-417)" "$NAME" "$key_try"
check_hasnt "control: and so is the right password" "$NAME" "$(pw_ssh "$MGMT4" "$PW" "$(token)" 2>&1)"
# Those two refusals add to sshd's penalty for this source, and the run on 279ce85 lost root here,
# so nothing below ran as root and admin stayed locked out for the rest of the test.
if held=$(root_back); then pass "root is let in again after the refusals, $held s later"; else fail "root is still shut out 300 s after the refusals"; fi
# The keys helper itself, run as sshd runs it, as its user, with %C for this source and for another:
# the lockout leaves admin's key out for this one only. The PAM account stage holds it as well, so the
# login above can be refused with this helper wrong, and this reads the helper on its own. The marker
# shows the helper ran, so a root login that failed can't pass for an empty answer.
helper() { box "su -s /bin/sh flintauth -c '/usr/libexec/flintwall/flint-auth keys admin \"$1 50000 $MGMT4 22\"' 2>&1; echo HELPER-RAN-\$?"; }
out=$(helper 10.92.0.1)
check_has "the keys helper ran, for this source" HELPER-RAN-0 "$out"
check_hasnt "and gives sshd no key for admin from this source" "ssh-" "$out"
check_has "control: from another source, it gives admin's key" "ssh-rsa" "$(helper 10.92.0.250)"
case "$key_try" in *"$NAME"*)
	echo "the key got in: $key_try"
	box "ls -ln /var/lib/flintwall/login; id flintauth; grep -a 'flint-auth\\|sshd' /var/log/flintwall/log | tail -12 | cut -c1-200"
	;;
esac
# Everything after this needs admin unlocked from this source: a failure here would fail it all.
if ! box 'flint /system/user unlock admin' >/dev/null 2>&1; then
	root_back >/dev/null
	box 'flint /system/user unlock admin' >/dev/null 2>&1 || fail "root couldn't unlock admin"
fi
st=$(box 'flint status /system/user admin' 2>&1)
check_has "control: root reads admin's status" uid "$st"
check_hasnt "and admin is locked out from nowhere now" "10.92.0.1 until" "$st"
sleep 6
check "unlocked, the right password works again" "$NAME" "$(pw_ssh "$MGMT4" "$PW" "$(token)" 2>&1)"
sleep 6

note "an attempt from another interface doesn't reach sshd"
box "ip link set eth0 up; ip addr add $OTHER4/24 dev eth0; sleep 2" || fail "root couldn't put an address on the other port"
LL=$(box "ip -6 -o addr show dev eth0 scope link" | awk '{ print $4 }' | cut -d/ -f1)
[ -n "$LL" ] && pass "the other port has a link-local address: $LL" || fail "no link-local address on the other port"
if ping -c 1 -W 2 "$OTHER4" >/dev/null 2>&1; then
	fail "control: the other port answered ping, and ping isn't allowed there either"
fi
check "the path itself works: the box answers ARP on the other port" 1 "$(ping -c 1 -W 2 "$OTHER4" >/dev/null 2>&1; ip neigh show "$OTHER4" dev vmbr90 | grep -cE 'REACHABLE|STALE|DELAY|PROBE')"
box ': >/var/log/flintwall/log'
try_other4=$(pw_ssh "$OTHER4" "$PW" "$(token)" 2>&1)
try_other6=$(pw_ssh "fe80::${LL#fe80::}%vmbr90" "$PW" "$(token)" 2>&1)
check_hasnt "IPv4 on the other port doesn't log in" "$NAME" "$try_other4"
check_hasnt "IPv6 on the other port doesn't log in" "$NAME" "$try_other6"
check_has "IPv4 got no answer at all" "timed out" "$try_other4"
check_has "IPv6 got no answer at all" "timed out" "$try_other6"
logs_in "control: the same attempt from the management port, IPv4" "$MGMT4" "$PW"
logs_in "control: the same attempt from the management port, IPv6" "$MGMT6" "$PW"
seen=$(box "sleep 2; grep -a sshd /var/log/flintwall/log")
check_hasnt "sshd never heard from the other network" "from 10.90.0.1 " "$seen"
check_hasnt "or over its IPv6" "from fe80:" "$seen"
check_has "control: it heard the management port" "from 10.92.0.1 " "$seen"
box 'rc-service flintwalld stop >/dev/null 2>&1; nft delete table inet flintwall'
# admin may log in from the management port's prefixes only (A-460), so with the table gone admin's
# password reaches sshd there and is refused by it, and root's key, allowed from that network, logs in.
check_has "control: with the table gone, that same attempt reaches sshd, which refuses admin there" "Permission denied" "$(pw_ssh "$OTHER4" "$PW" "$(token)" 2>&1)"
check "control: and root's key logs in on that address, so the table was what stopped it" root "$(ssh $SSH_OPTS "root@$OTHER4" 'id -un' 2>&1)"
box 'rc-service flintwalld start >/dev/null 2>&1'
_t=$(date +%s)
until [ -z "$(box /usr/libexec/flintwall/core-state 2>&1)" ] || [ $(($(date +%s) - _t)) -gt 60 ]; do sleep 2; done

note "the console: admin's password, and nothing for root (A-125)"
serial_mark "console, a wrong password"
serial_send '\r'
serial_wait 'login:' 20 >/dev/null || fail "no login prompt"
serial_send "$ADMIN\r"
serial_wait 'Password:' 10 >/dev/null || fail "no password prompt"
serial_send "$WRONG\r"
if serial_wait 'Login incorrect' 15 >/dev/null; then pass "the console refuses a wrong password"; else fail "the console took a wrong password"; fi
sleep 4
serial_mark "console, root"
serial_send '\r'
serial_wait 'login:' 20 >/dev/null || fail "no login prompt"
serial_send 'root\r'
serial_wait 'Password:' 10 >/dev/null || fail "no password prompt"
serial_send "$PW\r"
if serial_wait 'Login incorrect|root doesn.t log in here' 15 >/dev/null; then pass "the console refuses root"; else fail "the console took root"; fi
sleep 4
serial_mark "console, the password"
serial_login "$PW"
if serial_wait "\\[$ADMIN@$NAME\\] >" 20 >/dev/null; then pass "control: the console takes admin's password, into the CLI"; else fail "the console refused admin's password"; fi
serial_send '/quit\r'

note "the operator turns passwords off, with the key already in"
check "control: before, the key works" "$NAME" "$(with_key "$MGMT4" "$(token)")"
check "sshd says passwords are on" "passwordauthentication yes" "$(box 'sshd.pam -T -f /var/lib/flintwall/ssh/sshd_config | grep -i ^passwordauthentication')"
ssh_set '/system/service/ssh set password-auth=no'
sleep 2
check "sshd says passwords are off" "passwordauthentication no" "$(box 'sshd.pam -T -f /var/lib/flintwall/ssh/sshd_config | grep -i ^passwordauthentication')"
refused "the right password, once they're off, IPv4" "$MGMT4" "$PW"
refused "the right password, once they're off, IPv6" "$MGMT6" "$PW"
check "the key still works, IPv4" "$NAME" "$(with_key "$MGMT4" "$(token)")"
check "the key still works, IPv6" "$NAME" "$(with_key "$MGMT6" "$(token)")"

note "and that stays off through a reboot, and comes back when asked"
serial_mark "reboot, passwords off"
box reboot 2>/dev/null
sleep 8
wait_port || fail "sshd didn't come back"
wait_admin 90 || fail "admin's key doesn't log in after the reboot"
refused "the right password after a reboot" "$MGMT4" "$PW"
serial_mark "console, passwords off"
serial_login "$PW"
if serial_wait "\\[$ADMIN@$NAME\\] >" 20 >/dev/null; then pass "the console still takes the password"; else fail "the console refused the password"; fi
serial_send '/quit\r'
ssh_set '/system/service/ssh set password-auth=yes'
sleep 2
logs_in "control: with the setting back, the password works again" "$MGMT4" "$PW"

box poweroff 2>/dev/null
wait_stopped 60
results

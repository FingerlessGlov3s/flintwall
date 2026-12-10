#!/bin/sh
# T-GROUP-1 and T-USER-1 on the image as shipped, on IPv4 and IPv6. Written for the OS-test VMs and
# not yet run.
#
# T-GROUP-1: a group ops with /firewall:read,write, the commit permission and the ssh channel, and a
# user in it. Over SSH on each family a firewall change commits, /interface and /system/shell are
# refused, and a console login is refused. Dropping ssh from the group refuses the next login. The
# control is admin (a full user), who does all of it, and the right password, which shows each refusal is
# the group's and not a dead sshd.
# T-USER-1: expire-password, then SSH login on each family is held to set-password; after set-password it
# works; password-changed reads back. The control is the same user before the expiry.
#
# What a login prints comes from the box: a CLI command run over SSH as that user, never from this script.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

MGMT4=10.92.0.11
MGMT6=2001:db8:92::11
BOX=$MGMT4
PW=$(test_password)
OPSPW="Ops-$(test_password)-x"
NEWPW="New-$(test_password)-y"
NAME=fw-grpusr
ALLOWED="10.92.0.0/24,2001:db8:92::/64"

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
admin-password-hash=$(test_password_hash)
admin-ssh-key=$(pubkey)
EOF
}
wait_ports() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 150 ]; do
		timeout 3 bash -c "exec 3<>/dev/tcp/$MGMT4/22 && head -c 3 <&3" 2>/dev/null | grep -q SSH &&
			timeout 3 bash -c "exec 3<>/dev/tcp/$MGMT6/22 && head -c 3 <&3" 2>/dev/null | grep -q SSH && return 0
		sleep 2
	done
	return 1
}
# as <user> <password> <address> <CLI command>: one command over SSH with a password, its output and
# exit status. Spaced, as each refusal adds to sshd's penalty for this source.
as() {
	sleep 6
	PW_USER=$1 pw_ssh "$3" "$2" "$4" 2>&1
}
logs_in() { # <what> <user> <pw> <addr>
	if out=$(as "$2" "$3" "$4" '/system/identity get name') && [ "$out" = "$NAME" ]; then
		pass "$1: logged in and the CLI answered with the box's name"
	else
		fail "$1: $out"
	fi
}
login_refused() { # <what> <user> <pw> <addr>
	if out=$(as "$2" "$3" "$4" '/system/identity get name'); then
		fail "$1: logged in ($out)"
	else
		case "$out" in
		*"Permission denied"*) pass "$1: refused by sshd" ;;
		*) fail "$1: not refused by sshd: $out" ;;
		esac
	fi
}
# A refusal for permission says whose group does not allow it, or which permission is missing.
perm_text() {
	case "$1" in
	*"doesn't allow"* | *"doesn't have the"* | *E-PERM*) return 0 ;;
	esac
	return 1
}
cmd_refused() { # <what> <user> <pw> <addr> <command>
	out=$(as "$2" "$3" "$4" "$5")
	if perm_text "$out"; then pass "$1: refused for permission"; else fail "$1: not refused for permission: $out"; fi
}

note "install, and the first user's CLI"
answer >"$WORK/answer.conf"
install_box "$WORK/answer.conf" "grpusr" || results
to_real_boot_order
cold_boot "first boot"
wait_ports || {
	fail "no sshd on both families"
	results
}
root_login_on 180 || {
	fail "root login (and the first user's CLI) never came up"
	results
}

note "a group, and a user in it (admin makes both)"
admin 2>&1 <<EOF
/system/user/group add name=ops path-rules=/firewall:read,/firewall:write,/system/identity:read permissions=commit login-channels=ssh
/system/user add name=opsu group=ops password="$OPSPW" allowed-address=$ALLOWED
/commit confirm=5m message="test 20: group and user"
/confirm
EOF
check_has "the group is in the running config" ops "$(admin '/system/user/group print' 2>&1)"
sleep 10

note "T-GROUP-1 a: the control, admin (full), and the user of the group"
for fam in 4 6; do
	addr=$MGMT4
	[ "$fam" = 6 ] && addr=$MGMT6
	logs_in "control: admin, IPv$fam" admin "$PW" "$addr"
	logs_in "opsu in group ops, IPv$fam" opsu "$OPSPW" "$addr"
	login_refused "control: opsu with a wrong password, IPv$fam" opsu "wrong-$OPSPW" "$addr"
done

note "T-GROUP-1 b: what the group may do"
for fam in 4 6; do
	addr=$MGMT4
	[ "$fam" = 6 ] && addr=$MGMT6
	# the change and its commit are one CLI session: a staged change does not outlive its session
	printf '%s\n' "/firewall/alias-list add name=ops$fam type=host entries=192.0.2.$fam" '/commit message="ops change"' >"$WORK/ops-script"
	sleep 6
	out=$(PW_USER=opsu PW_STDIN="$WORK/ops-script" pw_ssh "$addr" "$OPSPW" 2>&1)
	if perm_text "$out"; then fail "IPv$fam: the group's firewall change was refused: $out"; else pass "IPv$fam: a firewall change by a member of ops went through the CLI"; fi
	check_has "IPv$fam: the box has the alias opsu made (read as admin)" "ops$fam" "$(admin '/firewall/alias-list print' 2>&1)"
	cmd_refused "IPv$fam: /interface" opsu "$OPSPW" "$addr" '/interface print'
	cmd_refused "IPv$fam: /system/shell" opsu "$OPSPW" "$addr" '/system/shell command=id'
	out=$(as admin "$PW" "$addr" '/interface print' 2>&1)
	if perm_text "$out"; then fail "control: admin was refused /interface: $out"; else pass "control: admin reads /interface"; fi
done

note "T-GROUP-1 c: console login is refused (the group has no console channel)"
serial_mark "console, opsu"
serial_send '\r'
serial_wait 'login:' 20 >/dev/null || fail "no login prompt"
serial_send 'opsu\r'
serial_wait 'Password:' 10 >/dev/null || fail "no password prompt"
serial_send "$OPSPW\r"
if serial_wait 'Login incorrect|not allowed|refused' 15 >/dev/null; then pass "the console refuses a user whose group lacks console"; else fail "the console took opsu"; fi
sleep 3

note "T-GROUP-1 d: dropping ssh from the group refuses the next login, at once, on both families"
admin 2>&1 <<EOF
/system/user/group set ops login-channels=console
/commit confirm=5m message="test 20: drop ssh"
/confirm
EOF
sleep 5
for fam in 4 6; do
	addr=$MGMT4
	[ "$fam" = 6 ] && addr=$MGMT6
	login_refused "opsu after ssh was dropped, IPv$fam" opsu "$OPSPW" "$addr"
	logs_in "control: admin still logs in, IPv$fam" admin "$PW" "$addr"
done
admin 2>&1 <<EOF
/system/user/group set ops login-channels=ssh
/commit confirm=5m message="test 20: ssh back"
/confirm
EOF
sleep 5
logs_in "control: opsu is back with ssh restored, IPv4" opsu "$OPSPW" "$MGMT4"

note "T-USER-1: expire-password, and set-password"
logs_in "control: opsu before the expiry, IPv4" opsu "$OPSPW" "$MGMT4"
admin '/system/user expire-password opsu' 2>&1
for fam in 4 6; do
	addr=$MGMT4
	[ "$fam" = 6 ] && addr=$MGMT6
	out=$(as opsu "$OPSPW" "$addr" '/system/identity get name' 2>&1)
	case "$out" in
	"$NAME") fail "IPv$fam: an expired password gave an ordinary session: $out" ;;
	*) pass "IPv$fam: an expired password does not give an ordinary session" ;;
	esac
	out=$(as opsu "$OPSPW" "$addr" "/system/user set-password opsu password=$NEWPW current-password=$OPSPW" 2>&1)
	echo "$out" | head -3
done
sleep 3
for fam in 4 6; do
	addr=$MGMT4
	[ "$fam" = 6 ] && addr=$MGMT6
	logs_in "IPv$fam: the new password after set-password" opsu "$NEWPW" "$addr"
	login_refused "IPv$fam: the old password after set-password" opsu "$OPSPW" "$addr"
done
check_has "password-changed reads back" "password-changed" "$(box 'flint status /system/user opsu' 2>&1)"

results

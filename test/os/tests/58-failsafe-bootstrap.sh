#!/bin/sh
# The failsafe beside the boot table (A-3613). The core's first apply removes the image's boot table
# (flintwall_bootstrap) in the second script of its apply. When that apply fails, and the retry does too,
# the core loads its failsafe, and the boot table is still there: both are input hooks at the same
# priority, so a packet must pass both. The boot table lets in port 22 only, so with SSH moved to 2222
# the failsafe's own rule for 2222 is cut off by the table beside it.
#
# Read from the runner, both families: with SSH on 2222 and the apply succeeding (the control), 2222 answers
# and 22 does not, so the port is really moved and the probe can tell. Then the first apply is made to
# fail by a stand-in for nft that refuses the one script that deletes the boot table (so the core's table
# loads, the boot table stays, and both attempts fail), and the box is rebooted: the core is in its
# failsafe state, and the moved port has to answer all the same. The boot table must be gone (the failsafe
# deletes it, in a transaction of its own), and the failsafe table must hold the same ways in. The stand-in
# is a flag file read by a script: it is taken away and the box rebooted at the end, to see the box normal.
#
# Only for the lab's VM: it swaps /usr/sbin/nft for a stand-in and puts it back.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
need_checks 14
serial_start
ensure_box
wait_settled

BOX6=${BOX6:-2001:db8:90::11}
BE=zroot/ROOT/fw-$IMG_VERSION
PW=$(test_password)
FLAG=/config/inject-nft-fail
with_root_writable() {
	box "zfs set readonly=off $BE; mount -o remount,rw /; $1; mount -o remount,ro /; zfs set readonly=on $BE"
}
# banner <address> <port>: the first line sshd sends, or nothing, from the runner
banner() {
	python3 - "$1" "$2" <<'EOP'
import socket, sys
a, p = sys.argv[1], int(sys.argv[2])
try:
    s = socket.create_connection((a, p), timeout=5)
    s.settimeout(5)
    print(s.recv(64).decode(errors="replace").split("\r")[0].strip())
except Exception as e:
    print("")
EOP
}
answers() { # <address> <port>: 1 when sshd answers
	case "$(banner "$1" "$2")" in SSH-*) echo 1 ;; *) echo 0 ;; esac
}
console_value() { # tag, command that prints a number: read back from the console
	serial_mark "console $1"
	serial_send "echo $1=\$($2).\r"
	serial_wait "$1=[0-9]+[.]" 20 >/dev/null
	serial_since | tr -d '\r' | sed -n "s/.*$1=\([0-9][0-9]*\)[.].*/\1/p" | tail -n 1
}
console_text() { # tag, command: the output, between two marks
	serial_mark "console text $1"
	serial_send "echo BEGIN$1; $2; echo END$1\r"
	serial_wait "END$1\$" 20 >/dev/null
	serial_since | tr -d '\r' | sed -n "/^BEGIN$1\$/,/^END$1\$/p"
}
# set_port <n>: SSH's port, committed with a confirm (a change to how management is reached needs one) and confirmed,
# in one session of the box's CLI
set_port() {
	_out=$(printf 'set /system/service/ssh port=%s
commit confirm=5m message=p8-failsafe acknowledge=all
commit-confirm
' "$1" | box flint 2>&1)
	case "$_out" in
	*'"status": "applied"'*'"confirmed": true'*) pass "the port is $1 (committed and confirmed)" ;;
	*) fail "the port change to $1 didn't apply: $_out" ;;
	esac
}
probe() { # <label> <want 22 v4> <want 2222 v4> <want 22 v6> <want 2222 v6>
	check "$1: port 22 over IPv4" "$2" "$(answers "$BOX" 22)"
	check "$1: port 2222 over IPv4" "$3" "$(answers "$BOX" 2222)"
	check "$1: port 22 over IPv6" "$4" "$(answers "$BOX6" 22)"
	check "$1: port 2222 over IPv6" "$5" "$(answers "$BOX6" 2222)"
}
cleanup() {
	# put the stand-in away if the test ended with it in place and the box answers
	box "rm -f $FLAG" >/dev/null 2>&1
	vm_unlock
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP

# The box as the last test left it may have no IPv6 management address (21 installs without one), and the runner may
# have lost its own on the bridge (13 and 16 take it off): both families are read, so make both ready, installing the
# box with its address when it has none (a run read "0" on every IPv6 line for want of it).
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
if [ "$(answers "$BOX6" 22)" != 1 ]; then
	note "the box has no IPv6 management address: installed again with $BOX6"
	PASS_HASH=$(test_password_hash)
	export PASS_HASH
	LABEL=58-v6 install_and_boot "mgmt-ipv6=$BOX6/64" || results
	wait_settled
fi

note "control: before anything, sshd is on 22 on both families"
probe "before" 1 0 1 0

note "SSH moves to 2222, which the core applies"
set_port 2222
sleep 5
probe "port moved, apply succeeded (control)" 0 1 0 1
SSH_OPTS="$SSH_OPTS -p 2222"
reboot_box "boot with ssh on 2222"
wait_ssh 150 || fail "no SSH on 2222 after the reboot"
wait_settled
probe "after a normal boot (control)" 0 1 0 1
check "control: the boot table is gone after a normal boot" 0 "$(box 'nft list tables | grep -c flintwall_bootstrap')"

note "the stand-in for nft: it refuses the script that deletes the boot table while the flag file is there"
with_root_writable 'cp -p /usr/sbin/nft /usr/sbin/nft.real; cat >/usr/sbin/nft <<"EOS"
#!/bin/sh
if [ "$1" = "-f" ] && [ "$2" = "-" ] && [ -e /config/inject-nft-fail ]; then
	t=$(mktemp /run/nftw.XXXXXX); cat >"$t"
	if grep -q "delete table inet flintwall_bootstrap" "$t"; then rm -f "$t"; echo "injected failure" >&2; exit 1; fi
	/usr/sbin/nft.real -f "$t"; rc=$?; rm -f "$t"; exit $rc
fi
exec /usr/sbin/nft.real "$@"
EOS
chmod 755 /usr/sbin/nft'
check "control: the stand-in is in place" 1 "$(box 'grep -c injected /usr/sbin/nft')"
box "touch $FLAG; sync"
reboot_box "boot with the first apply failing"
serial_wait 'login:' 180 >/dev/null && pass "a login prompt came up" || fail "no login prompt"
sleep 20
serial_root "$PW" "console, failsafe" || fail "no root shell on the serial console"
BEFORE=$(console_text KERN "nft list tables")
echo "$BEFORE"
check "the core is in its failsafe state (its input chain drops by default)" 1 "$(console_value FSAFE "nft list chain inet flintwall input | grep -c 'policy drop'")"
check "the failure was the injected one, not another" 1 "$(console_value ALARM "cat /var/log/flintwalld.log /run/flintwall/flintwalld.log 2>/dev/null | grep -c 'injected failure'" | sed 's/^[1-9][0-9]*$/1/')"
console_text RULES "nft list ruleset" | cut -c1-200
check "the failsafe has a rule for port 2222 on both families" 2 "$(console_value R2222 "nft list chain inet flintwall input | grep -c 'dport 2222 accept'")"
check "sshd listens on 2222, on both families" 2 "$(console_value L2222 "ss -ltn | grep -c ':2222 '")"
BT=$(console_value BOOTTBL "nft list tables | grep -c flintwall_bootstrap")
note "boot tables present after the failsafe: $BT"
check "the boot table is gone: the failsafe removed it" 0 "$BT"
probe "the failsafe state" 0 1 0 1
if [ "$BT" != 0 ]; then
	# What dropped it: with the boot table taken away by hand, and nothing else changed, 2222 answers.
	serial_send "nft delete table inet flintwall_bootstrap; echo DELETED\$((40+2))\r"
	serial_wait 'DELETED42' 20 >/dev/null
	probe "the boot table deleted by hand (what the failsafe should have done)" 0 1 0 1
fi
console_text CTR "nft list ruleset | grep -E 'dport|counter packets' | head -n 20" | cut -c1-200

note "put right: the stand-in goes, and the box boots normally on 2222"
REBOOT_FROM=$(boot_id)
serial_send "rm -f $FLAG; zfs set readonly=off $BE; mount -o remount,rw /; mv -f /usr/sbin/nft.real /usr/sbin/nft; mount -o remount,ro /; zfs set readonly=on $BE; echo REPAIRED\$((40+2))\r"
serial_wait 'REPAIRED42' 30 >/dev/null && pass "the stand-in is out" || fail "the repair didn't finish"
serial_send 'reboot\r'
sleep 10
wait_ssh 240 || fail "no SSH on 2222 at the end"
wait_settled
probe "normal again" 0 1 0 1
check "the real nft is back" 0 "$(box 'grep -c injected /usr/sbin/nft')"
set_port 22
SSH_OPTS=${SSH_OPTS% -p 2222}
sleep 5
probe "port back" 1 0 1 0
results

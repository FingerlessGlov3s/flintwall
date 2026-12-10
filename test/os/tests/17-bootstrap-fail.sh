#!/bin/sh
# A-73: the bootstrap firewall won't load, so the box starts no interface at all, the
# management port included, and the core isn't started. Read from the console, as nothing answers on
# the network: every link but loopback is down with no address, on both families, nothing listens
# beyond loopback, and no core table is in the kernel. The controls are the same box with the table
# whole, where the port is up with its address and SSH answers, and the repaired box, where running
# net-apply and restarting the core brings the port and the core back.
#
# Only for the lab's VM: it breaks the boot's firewall on purpose and puts it right from the console.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start
ensure_box

BE=zroot/ROOT/fw-$IMG_VERSION
PW=$(test_password)
NFT=/etc/flintwall/bootstrap.nft.in
with_root_writable() {
	box "zfs set readonly=off $BE; mount -o remount,rw /; $1; mount -o remount,ro /; zfs set readonly=on $BE"
}
# Typed on the console, run in the rescue shell, and read back as "<tag>=<number>." from the kernel's
# answer. The echo of the typed line has "$(" where the number goes, so only the real output matches.
# The commands hold no backslash and no percent sign, as serial_send runs its text through printf.
console_value() { # tag, command that prints a number
	serial_mark "console $1"
	serial_send "echo $1=\$($2).\r"
	serial_wait "$1=[0-9]+[.]" 20 >/dev/null
	serial_since | tr -d '\r' | sed -n "s/.*$1=\([0-9][0-9]*\)[.].*/\1/p" | tail -n 1
}

note "control: with the table whole, the port is up with its address, the core runs, SSH answers"
UP=$(box "ip -o link show up | grep -vc ' lo:'")
[ "$UP" -ge 1 ] && pass "control: $UP link is up besides loopback" || fail "control: no link is up, so the checks below can't fail"
check "control: the management port has the IPv4 address net.conf asked for" "$(box "sed -n 's/^MGMT_IPV4=//p' /config/bootstrap/net.conf")" "$(box "ip -4 -o addr show dev \$(cat /run/flintwall/management-port) scope global | awk '{ print \$4 }' | head -n 1")"
box 'pidof flintwalld' >/dev/null && pass "control: the core is running" || fail "control: the core isn't running"
check "control: no failure marker" 0 "$(box 'ls /run/flintwall/bootstrap-failed 2>/dev/null | wc -l')"
if [ "$(box "sed -n 's/^MGMT_IPV6=//p' /config/bootstrap/net.conf")" != none ]; then
	V6=$(box "grep -vc '^00000000000000000000000000000001' /proc/net/if_inet6")
	[ "$V6" -ge 1 ] && pass "control: the port carries an IPv6 address ($V6 besides loopback)" || fail "control: no IPv6 address besides loopback with IPv6 asked for"
fi

note "the table won't load: nothing is started"
with_root_writable "echo 'this is not nft' >>$NFT"
check "control: the broken line is in the file the boot loads" 1 "$(box "grep -c 'this is not nft' $NFT")"
reboot_box "bootstrap firewall broken"
serial_wait 'ALARM: the bootstrap firewall did not load, so no interface was started' 150 >/dev/null && pass "the alarm reached the console" || fail "no alarm on the console that the table didn't load"
serial_wait 'ALARM: the core isn.t started' 90 >/dev/null && pass "and that the core isn't started" || fail "no alarm that the core isn't started"
serial_wait 'login:' 90 >/dev/null && pass "a login prompt came up" || fail "no login prompt"
if box true 2>/dev/null; then fail "SSH answered with the bootstrap firewall broken: an interface is up unfiltered"; else pass "SSH isn't reachable"; fi
serial_root "$PW" "console, bootstrap broken" || fail "no root shell on the serial console"
check "no link is up but loopback" 0 "$(console_value UPLINKS "ip -o link show up | grep -vc ': lo:'")"
check "and none has an IPv4 address but loopback" 0 "$(console_value ADDR4 "ip -4 -o addr show | grep -vc ' lo '")"
check "nor an IPv6 address, link-local included" 0 "$(console_value ADDR6 "grep -vc '^00000000000000000000000000000001 ' /proc/net/if_inet6")"
check "nor a default route on either family" 0 "$(console_value ROUTES "(ip -4 route show default; ip -6 route show default) | grep -c default")"
check "the core isn't running" 0 "$(console_value CORE "pidof flintwalld | wc -w")"
check "the failure marker is there" 1 "$(console_value MARKER "ls /run/flintwall/bootstrap-failed | wc -l")"
check "no table of the core's is loaded" 0 "$(console_value TABLES "nft list tables | grep -c flintwall")"
check "forwarding is off" 0 "$(console_value FWD4 "cat /proc/sys/net/ipv4/ip_forward")"
check "and on IPv6" 0 "$(console_value FWD6 "cat /proc/sys/net/ipv6/conf/all/forwarding")"
# sshd listens on every address whether or not a link is up, so listeners say nothing: the links above do.
check "a login is told, by core-state" 1 "$(console_value COREMSG "/usr/libexec/flintwall/core-state | grep -c 'bootstrap firewall didn.t load'")"

note "put right from the console: the port and the core come back"
serial_send "sed -i '/this is not nft/d' $NFT 2>/dev/null || { zfs set readonly=off $BE; mount -o remount,rw /; sed -i '/this is not nft/d' $NFT; mount -o remount,ro /; zfs set readonly=on $BE; }\r"
sleep 3
serial_send '/usr/libexec/flintwall/net-apply /config/bootstrap/net.conf; echo APPLIED$((40+2))\r'
serial_wait 'APPLIED42' 60 >/dev/null && pass "ran net-apply" || fail "net-apply didn't finish"
# With the bootstrap table loaded and the core not yet taken over, the output chain is there and
# the login helper's uid (950) reaches nothing, with root's connection to the same port as the control.
check "the bootstrap table's output chain drops the login helper's uid" 1 "$(console_value HELPERDROP "nft list chain inet flintwall_bootstrap output | grep -c 'skuid 950 drop'")"
check "control: root reaches sshd on loopback" 1 "$(console_value ROOTSSH "nc -w 2 127.0.0.1 22 </dev/null | grep -c SSH")"
check "the login helper's uid reaches nothing on loopback" 0 "$(console_value UID950SSH "su -s /bin/sh -c 'nc -w 2 127.0.0.1 22 </dev/null' \$(grep ':950:' /etc/passwd | cut -d: -f1) | grep -c SSH")"
serial_send 'rc-service flintwalld restart; echo REPAIR$((40+2))\r'
serial_wait 'REPAIR42' 90 >/dev/null && pass "restarted the core" || fail "the repair didn't finish"
wait_ssh 60 && pass "SSH answers again" || fail "no SSH after the repair"
check "the file is whole" 0 "$(box "grep -c 'this is not nft' $NFT")"
check "the marker is gone" 0 "$(box 'ls /run/flintwall/bootstrap-failed 2>/dev/null | wc -l')"
serial_root_exit
reboot_box "back to normal"
wait_ssh 120 && wait_settled || fail "no SSH at the end"
box 'pidof flintwalld' >/dev/null && pass "a normal boot starts the core" || fail "the core didn't start on a normal boot"
results

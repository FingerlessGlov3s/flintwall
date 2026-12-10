#!/bin/sh
# The management port, on both families: an install on IPv6 only, on the box's second port, found by
# its hardware address, with an address written the awkward way. Then DHCP, DHCPv6 and SLAAC, from a
# server on the private bridge, which is the builder. Everything here stays on vmbr902.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

MAC1=$(mac_of net1)
BUILDER_ADDR=${BUILDER_ADDR:-10.90.0.22}
builder() { ssh $SSH_OPTS "root@$BUILDER_ADDR" "$@"; }
ADDR6=2001:db8:92::11

note "an install on IPv6 only, on the second port, spelled in capitals and in full"
cat >"$WORK/answer.conf" <<EOF
answer-version=1
action=install
wipe=yes
on-success=poweroff
disks=/dev/sda
hostname=fw-six
serial=ttyS0,115200n8
primary=serial
mgmt-port=mac:$(echo "$MAC1" | tr 'a-f' 'A-F')
mgmt-ipv6=2001:0DB8:0092:0000:0000:0000:0000:0011/64
mgmt-gateway6=FE80::1
dns=2001:0DB8::53
admin-ssh-key=$(pubkey)
admin-password-hash=$(test_password_hash)
EOF
install_box "$WORK/answer.conf" "IPv6 only" || results
to_real_boot_order
cold_boot "first boot, IPv6 only"
box6() { ssh $SSH_OPTS "root@$ADDR6" "$@"; }
# Root at that address. A new mode is a new first config, which has no root login, so the first time
# sshd refuses root, wait_ssh turns it on through admin's CLI (A-300).
reach() {
	_b=$BOX
	BOX=$1
	wait_ssh 1 >/dev/null 2>&1
	_r=$?
	BOX=$_b
	return $_r
}
_t=$(date +%s)
until reach "$ADDR6" || [ $(($(date +%s) - _t)) -gt 240 ]; do sleep 1; done
box6 true && pass "SSH answers over IPv6, on the second port" || { fail "no SSH over IPv6"; serial_since | tail -30 | cut -c1-150; results; }
IF=$(box6 "for d in /sys/class/net/*; do [ \"\$(cat \$d/address)\" = '$MAC1' ] && echo \${d##*/}; done")
check "the port was found by its address, and it's the second" eth1 "$IF"
check "stored in one spelling" "MGMT_IPV6=2001:db8:92::11/64" "$(box6 'grep ^MGMT_IPV6 /config/bootstrap/net.conf')"
check "gateway stored in one spelling" "MGMT_GATEWAY6=fe80::1" "$(box6 'grep ^MGMT_GATEWAY6 /config/bootstrap/net.conf')"
check "and the MAC" "MGMT_PORT=mac:$MAC1" "$(box6 'grep ^MGMT_PORT /config/bootstrap/net.conf')"
check_has "the kernel has the address" "inet6 2001:db8:92::11/64" "$(box6 "ip -6 addr show dev $IF")"
check_has "the kernel has the gateway" "default via fe80::1 dev $IF" "$(box6 'ip -6 route show default')"
check "resolver, in one spelling" "nameserver 2001:db8::53" "$(box6 cat /run/resolv.conf)"
check "no IPv4 address anywhere but loopback" "" "$(box6 "ip -4 -o addr show | grep -v ' lo '")"
check_has "the other port stays down" "DOWN" "$(box6 'ip -br link show eth0')"
check "no address on the other port, so nothing is on that network" "" "$(box6 "ip -o addr show dev eth0")"
if ping -c 1 -W 2 10.90.0.11 >/dev/null 2>&1; then fail "the first port answers, and it shouldn't be up"; else pass "control: nothing answers on the first port's address"; fi

note "the firewall, on IPv6: deny, with a control"
# BusyBox's nc listens on IPv4 only. A second sshd is a listener on both, and its banner is the token.
banner6() { timeout 4 bash -c "exec 3<>/dev/tcp/$ADDR6/5556 && head -c 7 <&3" 2>/dev/null; }
box6 '/usr/sbin/sshd.pam -p 5556 -o PidFile=/run/test-sshd.pid'
sleep 1
check "a listener is really there, on both families" 2 "$(box6 'ss -H -ltn | grep -c :5556')"
check "TCP to another port is dropped, IPv6" "" "$(banner6)"
check "ICMPv6 echo on the management port" 0 "$(ping -6 -c 1 -W 2 "$ADDR6" >/dev/null 2>&1; echo $?)"
box6 'rc-service flintwalld stop >/dev/null 2>&1; nft delete table inet flintwall'
check "control: with the table gone that same probe gets the banner" "SSH-2.0" "$(banner6)"
box6 'kill $(cat /run/test-sshd.pid)'

note "from here, addresses come from a server on the bridge: the builder"
builder 'apk add -q dnsmasq 2>/dev/null; ip link set eth1 up; ip addr replace 10.92.0.2/24 dev eth1; ip -6 addr replace 2001:db8:92::2/64 dev eth1 nodad
pkill dnsmasq; rm -f /tmp/m1-leases
dnsmasq --port=0 --interface=eth1 --bind-interfaces --dhcp-range=10.92.0.100,10.92.0.120,255.255.255.0,1h \
	--dhcp-option=3,10.92.0.2 --dhcp-option=6,192.0.2.53 \
	--dhcp-range=2001:db8:92::100,2001:db8:92::1ff,slaac,64,1h --enable-ra --ra-param=eth1,10,1800 --dhcp-option=option6:dns-server,[2001:db8::53] \
	--dhcp-leasefile=/tmp/m1-leases --pid-file=/tmp/m1-dnsmasq.pid --log-dhcp --log-facility=/tmp/m1-dnsmasq.log'
builder 'pidof dnsmasq >/dev/null' && pass "the server is running" || fail "no server on the bridge"

# reboot_with <ipv4> <ipv6>: sets the port's addressing, and reboots. Waits for an address.
# A new mode is what a new install with that answer would have, and that includes its first config.
set_net() {
	box "$NEVER_COMMITTED"
	box "cat >/config/bootstrap/net.conf <<EOF
MGMT_PORT=mac:$MAC1
MGMT_IPV4=$1
MGMT_GATEWAY4=
MGMT_IPV6=$2
MGMT_GATEWAY6=
DNS=
EOF"
}
leases() { builder cat /tmp/m1-leases; }
# Waits for the lease file to name this port on the family asked for, and returns the address
lease4() { leases | awk -v m="$MAC1" '$2 == m { print $3 }' | head -1; }
wait_for() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		out=$("$2")
		if [ -n "$out" ]; then
			echo "$out"
			return 0
		fi
		sleep 1
	done
	return 1
}

note "DHCPv4"
BOX=$ADDR6
set_net dhcp none
serial_mark "DHCPv4"
box reboot 2>/dev/null
sleep 5
if A4=$(wait_for 120 lease4); then pass "the server gave a lease: $A4"; else fail "no IPv4 lease"; fi
_t=$(date +%s)
until reach "$A4" || [ $(($(date +%s) - _t)) -gt 240 ]; do sleep 1; done
reach "$A4" || {
	fail "can't reach the box on its lease, so the rest can't run"
	results
}
BOX=$A4
check_has "the box has it" "inet $A4/24" "$(box "ip -4 addr show dev $IF")"
check_has "and the server's gateway" "default via 10.92.0.2" "$(box 'ip route show default')"
check_has "and its resolver" "nameserver 192.0.2.53" "$(box cat /run/resolv.conf)"
clients=$(box "ps -o args | grep '[d]hcpcd'")
echo "$clients" | cut -c1-80
check_has "a client is running for IPv4" "[ip4]" "$clients"
check_hasnt "and not for IPv6" "[ip6]" "$clients"
check "no IPv6 on the port, as asked" "" "$(box "ip -6 -o addr show dev $IF")"

note "SLAAC, with IPv4 by DHCP alongside"
set_net dhcp auto
serial_mark "SLAAC"
box reboot 2>/dev/null
sleep 8
if A4=$(wait_for 120 lease4); then pass "IPv4 lease: $A4"; fi
_t=$(date +%s)
until reach "$A4" || [ $(($(date +%s) - _t)) -gt 240 ]; do sleep 1; done
reach "$A4" || {
	fail "can't reach the box on its lease, so the rest can't run"
	results
}
BOX=$A4
slaac() { box "ip -6 -o addr show dev $IF scope global" | awk '{ print $4 }' | head -1; }
if S=$(wait_for 30 slaac); then pass "the box took an address from router advertisements: $S"; else fail "no SLAAC address"; fi
check_has "from the advertised prefix" "2001:db8:92:" "$S"
route6() { box 'ip -6 route show default'; }
R=$(wait_for 30 route6)
check_has "and a route from the router" "default via fe80:" "$R"
check_has "reachable" "0" "$(ping -6 -c 1 -W 2 "${S%/*}" >/dev/null 2>&1; echo $?)"

note "DHCPv6, on its own: a lease by DUID, which must survive a reboot"
set_net none dhcp
serial_mark "DHCPv6"
box reboot 2>/dev/null
sleep 8
lease6() { leases | awk '$1 ~ /^[0-9]+$/ && $3 ~ /^2001:db8:92::/ { print $3 }' | tail -1; }
if A6=$(wait_for 120 lease6); then pass "the server gave a DHCPv6 lease: $A6"; else fail "no DHCPv6 lease"; fi
_t=$(date +%s)
until reach "$A6" || [ $(($(date +%s) - _t)) -gt 240 ]; do sleep 1; done
reach "$A6" || {
	fail "can't reach the box on its DHCPv6 lease, so the rest can't run"
	results
}
box6x() { ssh $SSH_OPTS "root@$A6" "$@"; }
check_has "the box has it" "$A6" "$(box6x "ip -6 -o addr show dev $IF")"
check "no IPv4" "" "$(box6x "ip -4 -o addr show dev $IF")"
duid1=$(box6x 'cat /var/lib/flintwall/dhcpcd/duid 2>/dev/null')
[ -n "$duid1" ] && pass "the DUID is on the state dataset" || fail "no DUID on the state dataset"
serial_mark "DHCPv6, second boot"
box6x reboot 2>/dev/null
sleep 8
_t=$(date +%s)
until reach "$A6" || [ $(($(date +%s) - _t)) -gt 240 ]; do sleep 1; done
reach "$A6" && pass "the same address after a reboot" || fail "the address changed after a reboot"
check "the same DUID" "$duid1" "$(box6x 'cat /var/lib/flintwall/dhcpcd/duid')"

note "no server: the boot doesn't wait for one, and SSH starts anyway"
builder 'pkill dnsmasq; true'
set_net_cmd="cat >/config/bootstrap/net.conf <<EOF
MGMT_PORT=mac:$MAC1
MGMT_IPV4=dhcp
MGMT_GATEWAY4=
MGMT_IPV6=$ADDR6/64
MGMT_GATEWAY6=
DNS=
EOF"
box6x "$set_net_cmd"
serial_mark "no DHCP server"
box6x reboot 2>/dev/null
sleep 8
_t=$(date +%s)
until reach "$ADDR6" || [ $(($(date +%s) - _t)) -gt 240 ]; do sleep 1; done
box6 true && pass "SSH is up over the static IPv6 address, with no DHCPv4 server" || fail "the boot waited for DHCP"
check_has "and the IPv4 client is still trying" "[ip4]" "$(box6 "ps -o args | grep '[d]hcpcd'")"
builder 'ip addr flush dev eth1; ip link set eth1 down; rm -f /tmp/m1-leases /tmp/m1-dnsmasq.pid /tmp/m1-dnsmasq.log; true'
box6 poweroff 2>/dev/null
wait_stopped 60
results

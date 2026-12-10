#!/bin/sh
# What Renew on a DHCP client sends (A-5380), on both families. A fresh install, eth1
# (vmbr902) a DHCP client of servers on the runner: for IPv4 a strict scripted server (dhcp4-strict.py, A-5471)
# that answers each DHCPREQUEST by the state RFC 2131 4.3.2 says it is in, and NAKs one valid in no state, as the
# real line's server did; for IPv6 dnsmasq. The capture is read for what the RFCs ask of a renewal, not for what
# dhcpcd happens to send:
#   IPv4   RFC 2131 4.3.2 and 4.4.5, RENEWING: a DHCPREQUEST unicast to the lease's server, from the lease
#          address, with ciaddr the lease address; the server ACKs it and the address is kept
#   IPv6   RFC 8415 18.2.4: a Renew (not a Rebind, Confirm or Solicit), with the server's DUID; a Reply, and
#          the address is kept
# The controls. The server's own: a client of the runner's (a network namespace on the same segment) sends each
# request shape, and the server ACKs the valid ones and NAKs the real line's request (no ciaddr, no requested
# address, no server id), a request for an address wrong for the network, and a renewal of a lease it ended, so
# the "ACK" and "no NAK" checks below can fail. The old command, dhcpcd -n, on the box by hand: it reboots the
# interface and broadcasts its REQUEST, which the "unicast" and "no broadcast" checks tell apart from the
# renewal. Whether the server NAKs it depends on the request's ciaddr: dhcpcd leaves ciaddr out (the real line's
# request) only when its view of the address differs from the lease (A-5471), so here, with the address as the
# lease gave it, the old command is REBINDING-shaped and an RFC server ACKs it: a GAP line says so. If it ever
# sends the real line's request, the server NAKs it and the test checks that the address was lost. The IPv6
# control is the same command, which sends no Renew.
# The other-port overlap (A-3339): eth2 holds a static address in the lease's subnet and a host of the
# runner's sits on eth2's segment. The lease goes on with noprefixroute (A-3339) and a host route to its server by eth1,
# so the renewal is unicast out eth1 and ACKed, and the host is still reached by eth2 (its capture sees the pings, eth1's
# segment none). On master the renewal followed eth2's connected route and went unanswered. IPv4 only: a DHCPv6
# address is a /128, with no subnet to overlap; eth2 carries an IPv6 host too, as a control of the port itself.
# Every expected value is written here from the RFCs and the decision, not read from the box.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start
BOX6=${BOX6:-2001:db8:90::11}
GW6=${GW6:-2001:db8:90::1}
need_checks 70

DEV=vmbr902
SRV4=10.98.0.1
SRV6=2001:db8:98::1
SRVPY="$(pwd)/tests/dhcp4-strict.py"
NS=r78probe
LANNS=r78lan
LAN=vmbr905      # the box's eth2 segment (VLAN 2134), made by setup; LAN_NIC is the runner's port on it
LAN_NIC=${LAN_NIC:-eth5}
LANHOST4=10.98.0.100
LANHOST6=2001:db8:93::100
dm_stop() {
	if [ -s "$WORK/r78dm.spawn" ] && ps -o args= -p "$(cat "$WORK/r78dm.spawn")" 2>/dev/null | grep -q dnsmasq; then kill "$(cat "$WORK/r78dm.spawn")"; fi
	if [ -s "$WORK/r78s4.spawn" ] && ps -o args= -p "$(cat "$WORK/r78s4.spawn")" 2>/dev/null | grep -q dhcp4-strict; then kill "$(cat "$WORK/r78s4.spawn")"; fi
	rm -f "$WORK/r78dm.spawn" "$WORK/r78dm.leases" "$WORK/r78s4.spawn"
}
ns_down() {
	ip netns del $NS 2>/dev/null
	ip link del r78h 2>/dev/null
}
lan_down() {
	ip netns del $LANNS 2>/dev/null
	ip link del r78l 2>/dev/null
}
lab_down() {
	dm_stop
	ns_down
	lan_down
	ip addr del "$SRV4/24" dev $DEV 2>/dev/null
	ip -6 addr del "$SRV6/64" dev $DEV 2>/dev/null
}
trap 'lab_down' EXIT
trap 'exit 1' INT TERM HUP

note "a fresh install, static management on IPv4 and IPv6"
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" "mgmt-gateway6=$GW6" || results
wait_settled 120

ip addr replace "$SRV4/24" dev $DEV
ip -6 addr replace "$SRV6/64" dev $DEV nodad
dm_stop
ns_down
# Ten-minute leases, so nothing renews by itself (T1 is 5 minutes) while the test runs. dnsmasq serves IPv6
# only; the IPv4 server is the strict one.
dnsmasq --conf-file=/dev/null --port=0 --no-daemon --interface=$DEV --bind-interfaces \
	--dhcp-range=2001:db8:98::50,2001:db8:98::60,64,10m --enable-ra \
	--dhcp-leasefile="$WORK/r78dm.leases" --log-dhcp >"$WORK/r78dm.log" 2>&1 &
echo $! >"$WORK/r78dm.spawn"
: >"$WORK/r78s4.log"
python3 "$SRVPY" serve $DEV $SRV4 10.98.0.50 10.98.0.60 600 "$WORK/r78s4.log" >"$WORK/r78s4.err" 2>&1 &
echo $! >"$WORK/r78s4.spawn"
sleep 2

note "control: the IPv4 server's answers, from a client of the runner's own"
ip netns add $NS
ip link add r78h type veth peer name r78p
ip link set r78p netns $NS
ip link set r78h master $DEV up
ip -n $NS link set r78p up
ip -n $NS link set lo up
# The probe has no address until its first lease, so the answers' source has no route back in the namespace:
# reverse-path filtering would drop them before the socket (a real client reads them from a raw socket).
ip netns exec $NS sysctl -q -w net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.r78p.rp_filter=0
p=$(ip netns exec $NS python3 "$SRVPY" probe r78p 192.0.2.77 2>&1)
echo "$p" | sed 's/^/      /'
ns_down
check_has "server control: a lease is given" "PROBE selecting answer=ACK" "$p"
check_has "server control: INIT-REBOOT for the client's own address is ACKed" "PROBE init-reboot-own-address answer=ACK" "$p"
check_has "server control: RENEWING (unicast, ciaddr the lease) is ACKed" "PROBE renewing answer=ACK" "$p"
check_has "server control: REBINDING (broadcast, ciaddr the lease) is ACKed" "PROBE rebinding answer=ACK" "$p"
check_has "server control: INIT-REBOOT for an address wrong for the network is NAKed" "PROBE init-reboot-wrong-network answer=NAK" "$p"
check_has "server control: the real line's request (no ciaddr, requested address or server id) is NAKed" "PROBE no-ciaddr-no-requested-no-server-id answer=NAK" "$p"
check_has "server control: and the lease it ended is not renewed" "PROBE renewing-after-nak answer=NAK" "$p"
check_has "server control: a new lease renews again" "PROBE renewing-new-lease answer=ACK" "$p"

session() { box 'flint 2>&1; echo rc=$?'; }
cs() {
	_try=$(printf '%s\n' "$@" '/commit message="dhcp renew test"' | session)
	_ack=$(echo "$_try" | sed -n 's/.*\/commit acknowledge=\([A-Za-z0-9,-]*\).*/\1/p' | head -1)
	if [ -n "$_ack" ]; then _try=$(printf '%s\n' "$@" "/commit message=\"dhcp renew test\" acknowledge=$_ack" | session); fi
	echo "$_try"
}
# eth1 is in a zone: with none the firewall drops the box's own unicast DHCP (a renewal) and DHCPv6, as it
# does for any interface no zone owns (the first lab run saw no packet at all; the lease itself came
# through the client's raw socket).
out=$(cs '/interface/ethernet add default-name=eth1' '/firewall/zone add name=WANZ interfaces=eth1 role=wan' \
	'/ip/dhcp-client add interface=eth1 add-default-route=no' '/ipv6/dhcp-client add interface=eth1 request=address')
check_has "the clients are committed" "rc=0" "$out"
addr4() { box 'ip -4 -o addr show dev eth1 2>/dev/null' | grep -a -o 'inet 10\.98\.0\.[0-9]*' | cut -d' ' -f2; }
addr6() { box 'ip -6 -o addr show dev eth1 scope global 2>/dev/null' | grep -a -o 'inet6 2001:db8:98::[0-9a-f]*' | cut -d' ' -f2; }
t=$(date +%s)
until [ -n "$(addr4)" ] && [ -n "$(addr6)" ] || [ $(($(date +%s) - t)) -gt 120 ]; do sleep 3; done
A4=$(addr4)
A6=$(addr6)
MAC=$(box 'cat /sys/class/net/eth1/address' | tr -d '\r\n')
echo "    leased: $A4 and $A6 (eth1 $MAC)"
# srvlog: the strict server's lines about the box since a mark
srvmark() { wc -l <"$WORK/r78s4.log" | tr -d ' '; }
srvlog() { tail -n +"$(($1 + 1))" "$WORK/r78s4.log" | grep -a "$MAC"; }
check_has "IPv4: eth1 has a lease from the runner's server" "10.98.0." "$A4"
check_has "IPv6: eth1 has a lease from the runner's server" "2001:db8:98::" "$A6"

# cap <seconds> <command on the box>: the capture of DHCP on the runner's side around the command
cap() {
	timeout "$1" tcpdump -n -l -vv -i $DEV 'udp port 67 or udp port 68 or udp port 546 or udp port 547' >"$WORK/r78.cap" 2>/dev/null &
	sleep 2
	box "$2" >"$WORK/r78.out" 2>&1
	wait
	cat "$WORK/r78.cap"
}

note "Renew on the DHCPv4 client"
m=$(srvmark)
c=$(cap 14 'flint /ip/dhcp-client renew where interface=eth1 2>&1')
sl=$(srvlog "$m")
echo "$sl" | sed 's/^/      server: /'
check_has "IPv4: the server read the request as RENEWING, unicast, ciaddr the lease, and ACKed it" "state=RENEWING dst=unicast ciaddr=$A4 requested=- server-id=- answer=ACK" "$sl"
echo "    the action said: $(cat "$WORK/r78.out" | tr '\n' ' ' | cut -c1-200)"
echo "$c" | grep -a -E '> |DHCP-Message|Client-IP|Server-ID|Requested-IP' | head -12 | sed 's/^/      /'
check_has "IPv4: the action names the lease and its server" "$A4 from $SRV4" "$(cat "$WORK/r78.out")"
check_has "IPv4: a REQUEST went out" "DHCP-Message (53), length 1: Request" "$c"
check_has "IPv4: unicast from the lease address to the server" "$A4.68 > $SRV4.67" "$c"
check_has "IPv4: with ciaddr the lease address" "Client-IP $A4" "$c"
check_hasnt "IPv4: no broadcast request" "> 255.255.255.255.67" "$c"
check_has "IPv4: the server ACKs it" "DHCP-Message (53), length 1: ACK" "$c"
check_hasnt "IPv4: and does not NAK it" "NACK" "$c"
check "IPv4: the address is kept" "$A4" "$(addr4)"
check_hasnt "IPv4: no lease-nak on the box" "lease-nak" "$(box 'grep -a lease-nak /var/log/flintwalld.log 2>/dev/null | tail -3')"

note "Renew on the DHCPv6 client"
c=$(cap 14 'flint /ipv6/dhcp-client renew where interface=eth1 2>&1')
echo "    the action said: $(cat "$WORK/r78.out" | tr '\n' ' ' | cut -c1-200)"
echo "$c" | grep -a 'dhcp6' | head -6 | sed 's/^/      /'
check_has "IPv6: a Renew went out" "dhcp6 renew" "$c"
check_hasnt "IPv6: not a Rebind" "dhcp6 rebind" "$c"
check_hasnt "IPv6: not a Solicit" "dhcp6 solicit" "$c"
check_has "IPv6: the server replies" "dhcp6 reply" "$c"
check "IPv6: the address is kept" "$A6" "$(addr6)"
# A-5491: an address-only client's answered Renew was said as unanswered and counted.
check_has "IPv6: the action says it renewed" "outcome: renewed" "$(cat "$WORK/r78.out")"
check_hasnt "IPv6: and not that no answer came" "no answer came" "$(cat "$WORK/r78.out")"
st6=$(box 'flint /ipv6/dhcp-client print status terse where interface=eth1 2>&1')
echo "$st6" | grep -a -o -E 'status:(last-renew|renew-failures)=("[^"]*"|[^ ]*)' | sed 's/^/      /'
check_has "IPv6: renew-failures stays 0" " status:renew-failures=0" "$st6"
check_has "IPv6: and the renewal is the last one" "status:last-renew=" "$st6"
check_hasnt "IPv6: no renew-unanswered warning on the box" "renew-unanswered" "$(box 'grep -a renew-unanswered /var/log/flintwalld.log 2>/dev/null | tail -2')"

note "control: the old command, dhcpcd -n, on the box by hand"
m=$(srvmark)
c=$(cap 20 'dhcpcd -4 -n eth1 2>&1; sleep 6')
sl=$(srvlog "$m")
echo "$c" | grep -a -E '> |DHCP-Message|Client-IP|Server-ID|Requested-IP' | head -16 | sed 's/^/      /'
echo "$sl" | sed 's/^/      server: /'
check_has "control, IPv4: the old command sends a broadcast REQUEST" "> 255.255.255.255.67" "$c"
check_hasnt "control, IPv4: which the server does not read as RENEWING" "state=RENEWING" "$sl"
if echo "$sl" | grep -a -q 'state=none'; then
	# The real line's request: the server NAKs it, and the box must lose the address, as the line did.
	check_has "control, IPv4: the server NAKs the old command's request, as the real line's server did" "answer=NAK" "$sl"
	sleep 10
	check_hasnt "control, IPv4: and the box no longer has the address it renewed above" "$A4" "$(addr4)"
else
	gap "control, IPv4: the old command sent $(echo "$sl" | grep -a -o 'state=[A-Z-]*' | head -1 | cut -d= -f2) with ciaddr set, which an RFC 2131 server ACKs; dhcpcd leaves ciaddr out (the real line's request, NAKed in the server control above) only when its view of the address differs from the lease (A-5471)"
fi
c=$(cap 14 'dhcpcd -6 -n eth1 2>&1; sleep 4')
echo "$c" | grep -a 'dhcp6' | head -6 | sed 's/^/      /'
check_hasnt "control, IPv6: the old command sends no Renew" "dhcp6 renew" "$c"
check_has "control, IPv6: but sends something (the capture sees the box)" "dhcp6" "$c"

note "the lease's subnet is the port's own static subnet (A-3339)"
# The real box's layout: the port has a static address in the subnet the lease comes from. The lease went on as
# a /32 there, dhcpcd's renewal then had no ciaddr (its address's mask was not the lease's) and the server
# NAKed every one, silently. Now it goes on as sent and the renewal is a valid RENEWING request.
check_hasnt "control: no Renew was refused before this" "renew-refused" "$(box 'grep -a renew-refused /var/log/flintwalld.log 2>/dev/null | tail -2')"
out=$(cs '/ip/address add address=10.98.0.40/24 interface=eth1')
check_has "a static address in the lease's subnet is committed on eth1" "rc=0" "$out"
sleep 5
al=$(box 'ip -4 -o addr show dev eth1')
echo "$al" | sed 's/^/      /'
check_has "overlap: the lease address keeps the lease's own length" "inet $A4/24" "$al"
check_has "overlap: the static address is there beside it" "inet 10.98.0.40/24" "$al"
check_has "overlap: the subnet's route is on the port" "10.98.0.0/24 proto kernel scope link" "$(box 'ip -4 route show dev eth1')"
m=$(srvmark)
c=$(cap 18 'flint /ip/dhcp-client renew where interface=eth1 2>&1')
sl=$(srvlog "$m")
echo "$sl" | sed 's/^/      server: /'
echo "    the action said: $(cat "$WORK/r78.out" | tr '\n' ' ' | cut -c1-240)"
echo "$c" | grep -a -E '> |DHCP-Message|Client-IP|Server-ID|Requested-IP' | head -12 | sed 's/^/      /'
check_has "overlap, IPv4: the server read the request as RENEWING, unicast, ciaddr the lease, and ACKed it" "state=RENEWING dst=unicast ciaddr=$A4 requested=- server-id=- answer=ACK" "$sl"
check_hasnt "overlap, IPv4: no request the server NAKs (the real line's had no ciaddr)" "answer=NAK" "$sl"
check_has "overlap, IPv4: the request has ciaddr the lease address" "Client-IP $A4" "$c"
check_has "overlap, IPv4: the action says it renewed" "renewed eth1's lease of $A4" "$(cat "$WORK/r78.out")"
check_has "overlap, IPv4: the address is kept" "$A4" "$(addr4)"

note "the lease's subnet is another port's network: the renewal still leaves by the lease's port (A-3339)"
# eth1's own static address goes, and eth2 takes one in the lease's subnet, with a host of the runner's on eth2's segment.
if ! ip link show $LAN >/dev/null 2>&1; then
	ip link add $LAN type bridge && ip link set "$LAN_NIC" master $LAN && ip link set "$LAN_NIC" up && ip link set $LAN up
fi
lan_down
ip netns add $LANNS
ip link add r78l type veth peer name r78m
ip link set r78m netns $LANNS
ip link set r78l master $LAN up
ip -n $LANNS link set lo up
ip -n $LANNS link set r78m up
ip -n $LANNS addr add $LANHOST4/24 dev r78m
ip -n $LANNS -6 addr add $LANHOST6/64 dev r78m nodad
out=$(cs '/ip/address remove where address=10.98.0.40/24' '/interface/ethernet add default-name=eth2' \
	'/firewall/zone add name=LANZ interfaces=eth2' '/ip/address add address=10.98.0.200/24 interface=eth2' \
	'/ipv6/address add address=2001:db8:93::1/64 interface=eth2')
check_has "other port: eth2 takes an address in the lease's subnet, eth1's static one goes" "rc=0" "$out"
sleep 8
al=$(box 'ip -4 -o addr show dev eth1')
echo "$al" | sed 's/^/      /'
check_has "other port: the lease address keeps the lease's length" "inet $A4/24" "$al"
check_has "other port: with no route to its subnet (noprefixroute)" "noprefixroute" "$al"
check_hasnt "other port: eth1's static address is gone" "10.98.0.40" "$al"
rt=$(box 'ip -4 route show table main 10.98.0.0/24; echo ---; ip -4 route show table main '"$SRV4"'/32; echo ---; ip -4 route get '"$SRV4"'; ip -4 route get '"$LANHOST4")
echo "$rt" | sed 's/^/      /'
check_has "other port: the subnet's route is eth2's" "10.98.0.0/24 dev eth2 proto kernel" "$rt"
check_hasnt "other port: and not eth1's" "10.98.0.0/24 dev eth1" "$rt"
check_has "other port: a host route to the server by eth1" "$SRV4 dev eth1" "$(echo "$rt" | sed -n '/^---$/,/^---$/p')"
check_has "other port: the server is reached by eth1, from the lease address" "$SRV4 dev eth1 src $A4" "$rt"
check_has "other port: a host of the subnet is reached by eth2" "$LANHOST4 dev eth2 src 10.98.0.200" "$rt"
m=$(srvmark)
c=$(cap 18 'flint /ip/dhcp-client renew where interface=eth1 2>&1')
sl=$(srvlog "$m")
echo "$sl" | sed 's/^/      server: /'
echo "    the action said: $(cat "$WORK/r78.out" | tr '\n' ' ' | cut -c1-240)"
echo "$c" | grep -a -E '> |DHCP-Message|Client-IP' | head -8 | sed 's/^/      /'
check_has "other port, IPv4: the server read the request as RENEWING, unicast, ciaddr the lease, and ACKed it" "state=RENEWING dst=unicast ciaddr=$A4 requested=- server-id=- answer=ACK" "$sl"
check_has "other port, IPv4: unicast from the lease address to the server, on eth1's segment" "$A4.68 > $SRV4.67" "$c"
check_has "other port, IPv4: the action says it renewed" "renewed eth1's lease of $A4" "$(cat "$WORK/r78.out")"
check_has "other port, IPv4: in the outcome's word" "outcome: renewed" "$(cat "$WORK/r78.out")"
check "other port, IPv4: the address is kept" "$A4" "$(addr4)"
# The safety property: a host of the subnet is still the other port's. Captures on both segments around a ping.
# Each capture's pid is waited for by name: a bare wait here would wait for the test's own DHCP servers too.
timeout 12 tcpdump -n -l -i $LAN "icmp and host $LANHOST4" >"$WORK/r78lan.cap" 2>/dev/null &
lancap=$!
timeout 12 tcpdump -n -l -i $DEV "icmp and host $LANHOST4" >"$WORK/r78wan.cap" 2>/dev/null &
wancap=$!
sleep 2
pg=$(box "ping -c 3 -W 2 $LANHOST4 2>&1; ping -6 -c 3 -W 2 $LANHOST6 2>&1")
wait $lancap $wancap
echo "$pg" | grep -a -E 'packets|bytes from' | head -4 | sed 's/^/      /'
check_has "other port: a host of the subnet answers the box" "3 packets transmitted, 3 received" "$(echo "$pg" | head -8)"
check_has "other port: the pings were on eth2's segment" "$LANHOST4: ICMP echo request" "$(cat "$WORK/r78lan.cap")"
check "other port: and none on eth1's segment" "0" "$(grep -a -c "ICMP echo request" "$WORK/r78wan.cap")"
check_has "other port, IPv6 control: a host on eth2 answers by IPv6 too" "3 packets transmitted, 3 received" "$(echo "$pg" | tail -6)"

note "a Renew the server refuses is said, counted and logged (A-5481)"
# The server forgets its leases, so it NAKs the next renewal. Its NAK is broadcast (RFC 2131 4.1), which
# dhcpcd's socket for a bound lease does not take: the action watches for it.
kill -USR1 "$(cat "$WORK/r78s4.spawn")"
sleep 1
check_has "control: the server forgot its leases" "FORGET" "$(cat "$WORK/r78s4.log")"
m=$(srvmark)
c=$(cap 18 'flint /ip/dhcp-client renew where interface=eth1 2>&1')
sl=$(srvlog "$m")
echo "$sl" | sed 's/^/      server: /'
echo "    the action said: $(cat "$WORK/r78.out" | tr '\n' ' ' | cut -c1-240)"
check_has "refused, IPv4: the server NAKed the renewal" "state=RENEWING dst=unicast ciaddr=$A4 requested=- server-id=- answer=NAK" "$sl"
check_has "refused, IPv4: a NAK was on the wire" "NACK" "$c"
check_has "refused, IPv4: the action says the server refused it" "the server $SRV4 refused the renewal of eth1's lease of $A4" "$(cat "$WORK/r78.out")"
rl=$(box 'grep -a renew-refused /var/log/flintwalld.log 2>/dev/null | tail -2')
echo "$rl" | sed 's/^/      log: /'
check_has "refused, IPv4: the log says so" "renew-refused" "$rl"
check_has "refused, IPv4: and renew-failures counts it" "failures=1" "$rl"

note "Renew on a client that isn't running"
check_has "control: before the client goes, the host route to the server is there" "$SRV4 dev eth1" "$(box "ip -4 route show table main $SRV4/32")"
out=$(cs '/ip/dhcp-client set where interface=eth1 disabled=yes')
check_has "the client is disabled" "rc=0" "$out"
sleep 5
check "the host route to the server goes with the lease (A-3339)" "" "$(box "ip -4 route show table main $SRV4/32")"
check_has "IPv4: Renew is refused when the client isn't running" "no DHCP client is running on eth1" "$(box 'flint /ip/dhcp-client renew where interface=eth1 2>&1')"
check "IPv4: and no dhcpcd was started for it (its own pid file is not there)" gone "$(box 'test -e /run/dhcpcd/eth1-4.pid && echo there || echo gone')"
results

#!/bin/sh
# Traffic generator. Run as root on a VM with its test NIC on the same wire as the box.
#   gen.sh up             namespaces, VLANs, a real PPPoE concentrator and iperf3 servers
#   gen.sh test <target>  4 flows for 12 s each way, with latency under load, on one summary line
#   gen.sh down
set -u
NIC=${NIC:-eth1}
D=/root/fwt-gen

up() {
	[ -e /run/netns/fwt-c ] && [ -e /run/netns/fwt-i ] && ip -n fwt-i link show v30 >/dev/null 2>&1 && { echo already up; return 0; }
	down 2>/dev/null
	mkdir -p "$D"; chmod 700 "$D"
	modprobe -a 8021q pppoe pppox ppp_generic 2>/dev/null
	ip link set "$NIC" mtu 1508 up
	for spec in c:10 s:20 i:30; do
		ns=fwt-${spec%:*}; vl=${spec#*:}
		ip netns add "$ns"
		ip link del "v$vl" 2>/dev/null
		ip link add link "$NIC" name "v$vl" type vlan id "$vl"
		ip link set "v$vl" netns "$ns"
		ip -n "$ns" link set lo up
		ip netns exec "$ns" sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
	done
	ip -n fwt-c addr add 10.91.10.2/24 dev v10; ip -n fwt-c link set v10 mtu 1500 up
	ip -n fwt-c route add default via 10.91.10.1
	ip -n fwt-s addr add 10.91.20.2/24 dev v20; ip -n fwt-s link set v20 mtu 1500 up
	ip -n fwt-s addr add 203.0.113.10/32 dev lo
	ip -n fwt-s route add 10.91.10.0/24 via 10.91.20.1
	ip -n fwt-i link set v30 mtu 1508 up
	ip -n fwt-i addr add 203.0.113.20/32 dev lo
	ip netns exec fwt-i sysctl -qw net.ipv4.ip_forward=1
	# A real concentrator, offering PPP MTU 1500 on the 1508 link
	printf 'spike * spike 198.51.100.50\n' >"$D/secrets"
	cat >"$D/accel.conf" <<EOF
[modules]
pppoe
auth_pap
chap-secrets
ippool
[ppp]
mtu=1500
mru=1500
[pppoe]
ac-name=spike-ac
ppp-max-payload=1500
interface=v30
[chap-secrets]
chap-secrets=$D/secrets
gw-ip-address=198.51.100.1
EOF
	ip netns exec fwt-i accel-pppd -d -p "$D/accel.pid" -c "$D/accel.conf"
	for ns in fwt-s fwt-i; do ip netns exec "$ns" iperf3 -s -D --pidfile "$D/iperf-$ns.pid"; done
	echo up
}

down() {
	pkill accel-pppd; pkill iperf3
	for ns in fwt-c fwt-s fwt-i; do ip netns del "$ns" 2>/dev/null; done
	# Devices go away a moment after their namespace does
	for i in 1 2 3 4 5 6 7 8 9 10; do ip link show v30 >/dev/null 2>&1 || ip link show v10 >/dev/null 2>&1 || break; sleep 0.5; done
}

# Mbit/s from iperf3's last SUM line. "receiver" is what really arrived.
rate() { awk '/SUM/ && /receiver/ {r=$6" "$7} END {print r}'; }
lat() { awk -F/ '/^(rtt|round-trip)/ {printf "%.1f", $5}'; }

test_one() {
	t=$1
	ip netns exec fwt-c ping -c 3 -q -W 2 "$t" >/dev/null 2>&1 || { echo "UNREACHABLE $t"; return 1; }
	idle=$(ip netns exec fwt-c ping -c 5 -i 0.2 -q "$t" | lat)
	ip netns exec fwt-c ping -i 0.2 -w 11 -q "$t" >"$D/p1" 2>&1 &
	up=$(ip netns exec fwt-c iperf3 -c "$t" -P 4 -t 12 -f m 2>/dev/null | rate)
	wait $!; ul=$(lat <"$D/p1")
	ip netns exec fwt-c ping -i 0.2 -w 11 -q "$t" >"$D/p2" 2>&1 &
	dn=$(ip netns exec fwt-c iperf3 -c "$t" -P 4 -t 12 -f m -R 2>/dev/null | rate)
	wait $!; dl=$(lat <"$D/p2")
	printf 'up %s | down %s | idle %s ms, under upload %s ms, under download %s ms\n' "$up" "$dn" "$idle" "$ul" "$dl"
}

# Worst case: 64-byte UDP payloads as fast as the generator can send, one flow and one direction.
small() {
	t=$1
	out=$(ip netns exec fwt-c iperf3 -c "$t" -u -l 64 -b 0 -t 8 -f m 2>/dev/null)
	echo "$out" | awk '/receiver/ {split($(NF-2),a,"/"); got=a[2]-a[1]; printf "sent %d kpps, arrived %d kpps, loss %s", a[2]/8000, got/8000, $(NF-1)}'
	echo
}

case "${1:-}" in
small) small "$2" ;;
up) up ;;
down) down ;;
test) test_one "$2" ;;
*) echo "usage"; exit 1 ;;
esac

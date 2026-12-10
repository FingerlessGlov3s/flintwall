#!/bin/sh
# Hops past the tunnel's or session's far end, for the path MTU checks (scaling round 2, part C):
# a namespace "mid", a router, joined to the far end by a veth of the given MTU, and behind it a
# namespace "far" on a 1500 link, holding 198.51.100.6 and 2001:db8:b:2::2 with pmtu.py serving on
# port 7400. "far" says MSS 1460 whatever is between, so the client's full-size packets meet the
# router's WAN (which must say "too big" itself) and, with a narrower hop here, the far end's
# side of it, whose "too big" must come back through the router (and its NAT) to the client.
# Runs as root on the far end (the WireGuard peer or the test ISP), from /root/tp.
#   farhop.sh <mtu>     the hop between the far end and "mid" (again to change it)
#   farhop.sh flush     forget every path MTU learned past the far end ("far" and "mid"), so the
#                       next transfer finds them again (IPv4 keeps them on the route: it's remade)
#   farhop.sh off
set -u
D=/root/tp
off() {
	[ -f "$D/far.pid" ] && kill "$(cat "$D/far.pid")" 2>/dev/null
	rm -f "$D/far.pid"
	ip netns del far 2>/dev/null
	ip netns del mid 2>/dev/null
	ip link del vmid 2>/dev/null
}
case "${1:-}" in
off) off; echo "far hops off" ;;
flush)
	ip -n far -6 route flush cache
	ip -n mid -6 route flush cache
	ip -6 route flush cache
	ip -n far route del default; ip -n far route add default via 198.51.100.5
	ip -n mid route del default; ip -n mid route add default via 198.51.100.9
	ip route del 198.51.100.4/30; ip route add 198.51.100.4/30 via 198.51.100.10
	echo flushed ;;
[0-9]*)
	if ip netns list | grep -q '^mid'; then
		ip link set vmid mtu "$1"; ip -n mid link set m0 mtu "$1"
	else
		ip netns add mid
		ip netns add far
		ip link add vmid type veth peer name m0 netns mid
		ip -n mid link add m1 type veth peer name f0 netns far
		ip link set vmid mtu "$1" up
		ip -n mid link set m0 mtu "$1" up
		for n in mid far; do ip -n $n link set lo up; done
		ip -n mid link set m1 up
		ip -n far link set f0 up
		sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
		ip netns exec mid sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
		ip addr add 198.51.100.9/30 dev vmid
		ip addr add 2001:db8:b:3::1/64 dev vmid nodad
		ip -n mid addr add 198.51.100.10/30 dev m0
		ip -n mid addr add 2001:db8:b:3::2/64 dev m0 nodad
		ip -n mid addr add 198.51.100.5/30 dev m1
		ip -n mid addr add 2001:db8:b:2::1/64 dev m1 nodad
		ip -n far addr add 198.51.100.6/30 dev f0
		ip -n far addr add 2001:db8:b:2::2/64 dev f0 nodad
		ip route replace 198.51.100.4/30 via 198.51.100.10
		ip -6 route replace 2001:db8:b:2::/64 via 2001:db8:b:3::2
		ip -n mid route add default via 198.51.100.9
		ip -n mid -6 route add default via 2001:db8:b:3::1
		ip -n far route add default via 198.51.100.5
		ip -n far -6 route add default via 2001:db8:b:2::1
		setsid ip netns exec far python3 "$D/pmtu.py" serve 7400 >"$D/far.log" 2>&1 </dev/null &
		echo $! >"$D/far.pid"
	fi
	sleep 1
	echo "far hops: mtu $(cat /sys/class/net/vmid/mtu) to mid, 1500 to far, pmtu.py $(cat "$D/far.pid")"
	;;
*) echo "usage: farhop.sh <mtu>|flush|off"; exit 2 ;;
esac

#!/bin/sh
# The test ISP (a VM in the lab, test/lab/make-isp-vm.sh): accel-ppp as a PPPoE or an L2TP server
# on its test NIC, which it shares with the router's WAN NIC alone, and the server's addresses on a
# dummy behind it, so run.sh's traffic to the server ends here, through the session (scaling round 2,
# part C). Runs as root, from /root/tp, after `peer.sh server up` (which starts iperf3).
#   ispd.sh up pppoe [parent mtu] [ppp mtu]
#       PPPoE on eth1: the parent at 1500 (the session then 1492) unless given, e.g. 1508 and 1500
#       for RFC 4638's baby jumbo frames
#   ispd.sh up l2tp [ppp mtu]
#       L2TP on the underlay address 198.51.100.130 (the router's 198.51.100.129), both on eth1
#   ispd.sh up ipoe
#       no PPP: the router reaches the server through this VM by plain routing over the underlay,
#       the reference for the same VMs
#   ispd.sh sessions     the sessions and their interfaces
#   ispd.sh down
# Addresses: the server 198.51.100.2 and 2001:db8:b::2 (and 198.51.100.3, 2001:db8:b:1::3 for a
# second source), the ISP's end of each session 198.51.100.254, sessions from 198.51.100.200-250,
# and a /64 each from 2001:db8:100::/48 by router advertisement. The account is a throwaway, lab only.
set -u
D=/root/tp
NIC=${NIC:-eth1}
A=$D/accel

stop_accel() {
	if [ -f "$A/accel.pid" ]; then
		p=$(cat "$A/accel.pid")
		tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null | grep -q accel-pppd && kill "$p"
		for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$p" 2>/dev/null || break; sleep 1; done
		rm -f "$A/accel.pid"
	fi
}

down() {
	stop_accel
	rm -f "$D/peer.env"
	ip link del dummy0 2>/dev/null
	ip addr flush dev "$NIC"
	ip link set "$NIC" mtu 1500
	ip route del 192.0.2.0/24 2>/dev/null; ip route del 203.0.113.0/24 2>/dev/null
	ip -6 route del 2001:db8:a::/64 2>/dev/null; ip -6 route del 2001:db8:c::/64 2>/dev/null
	echo "isp down"
}

conf() {
	mtu=$2
	mkdir -p "$A"
	{
		echo "[modules]"
		echo "log_file"
		[ "$1" = l2tp ] && echo l2tp || echo pppoe
		printf 'auth_pap\nauth_chap_md5\nauth_mschap_v1\nauth_mschap_v2\nchap-secrets\nippool\nipv6pool\nipv6_nd\n'
		printf '[core]\nlog-error=%s/core.log\nthread-count=%s\n' "$A" "$(nproc)"
		printf '[ppp]\nverbose=0\nmin-mtu=1280\nmtu=%s\nmru=%s\nipv4=require\nipv6=allow\n' "$mtu" "$mtu"
		printf 'ipv6-intf-id=0:0:0:1\nipv6-peer-intf-id=0:0:0:2\nipv6-accept-peer-intf-id=1\nlcp-echo-interval=10\nlcp-echo-failure=6\nunit-preallocate=0\n'
		if [ "$1" = l2tp ]; then
			printf '[l2tp]\nverbose=0\nbind=198.51.100.130\nhost-name=isp-lab\nhello-interval=60\n'
		else
			printf '[pppoe]\nverbose=0\ninterface=%s\naccept-any-service=1\nac-name=isp-lab\n' "$NIC"
		fi
		printf '[client-ip-range]\n0.0.0.0/0\n::/0\n'
		printf '[chap-secrets]\ngw-ip-address=198.51.100.254\nchap-secrets=%s/chap-secrets\n' "$A"
		printf '[ip-pool]\ngw-ip-address=198.51.100.254\n198.51.100.200-250\n'
		printf '[ipv6-pool]\n2001:db8:100::/48,64\n'
		printf '[ipv6-nd]\nAdvManagedFlag=0\nAdvOtherConfigFlag=0\nAdvAutonomousFlag=1\nAdvOnLinkFlag=1\n'
		printf '[log]\nlog-file=%s/accel.log\nlevel=3\n' "$A"
		# accel-cmd's way in, on loopback only, to end the sessions from this side
		printf '[cli]\ntcp=127.0.0.1:2001\n'
	} >"$A/accel.conf"
	# The router's throwaway lab account: "lab", password "lab"
	printf 'lab * lab *\n' >"$A/chap-secrets"
	chmod 600 "$A/chap-secrets" "$A/accel.conf"
}

servers() {
	ip link del dummy0 2>/dev/null
	ip link add dummy0 type dummy
	ip link set dummy0 up
	for a in 198.51.100.2/32 198.51.100.3/32; do ip addr add "$a" dev dummy0; done
	for a in 2001:db8:b::2/128 2001:db8:b:1::3/128; do ip addr add "$a" dev dummy0 nodad; done
	# iperf3 and the holders bound to the addresses that moved: start them again
	[ -f "$D/iperf3.pid" ] && kill "$(cat "$D/iperf3.pid")" 2>/dev/null
	sleep 1
	iperf3 -s -D --pidfile "$D/iperf3.pid" --logfile "$D/iperf3.log" --forceflush
}

up() {
	down >/dev/null
	ip link set "$NIC" up
	sysctl -qw net.ipv6.conf."$NIC".accept_ra=0 net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	servers
	case "$1" in
	pppoe)
		ip link set "$NIC" mtu "${2:-1500}"
		conf pppoe "${3:-$(( ${2:-1500} - 8 ))}"
		# The routes back go into whichever ppp interface the session has (peer.sh, peer.env)
		printf 'NIC=$(ls /sys/class/net | grep "^ppp" | head -1)\nR4OUT=\nR6OUT=\n' >"$D/peer.env"
		;;
	l2tp)
		ip addr add 198.51.100.130/26 dev "$NIC"
		ip addr add 2001:db8:d::2/64 dev "$NIC" nodad
		conf l2tp "${2:-1500}"
		printf 'NIC=$(ls /sys/class/net | grep "^ppp" | head -1)\nR4OUT=\nR6OUT=\n' >"$D/peer.env"
		;;
	ipoe)
		ip addr add 198.51.100.130/26 dev "$NIC"
		ip addr add 2001:db8:d::2/64 dev "$NIC" nodad
		printf 'NIC=%s\nR4OUT=198.51.100.129\nR6OUT=2001:db8:d::1\n' "$NIC" >"$D/peer.env"
		echo "isp up: ipoe, $(ip -br addr show "$NIC")"
		return
		;;
	esac
	accel-pppd -c "$A/accel.conf" -p "$A/accel.pid" -d
	sleep 1
	[ -f "$A/accel.pid" ] && echo "isp up: $1, accel-pppd $(cat "$A/accel.pid"), $NIC mtu $(cat /sys/class/net/"$NIC"/mtu)" || { echo "accel-pppd FAILED"; cat "$A/core.log" 2>/dev/null; }
}

case "${1:-}" in
up) shift; up "$@" ;;
down) down ;;
sessions)
	for i in $(ls /sys/class/net | grep '^ppp'); do echo "$i: $(ip -br addr show "$i" | cut -c17-) mtu $(cat /sys/class/net/$i/mtu)"; done
	accel-cmd show sessions 2>/dev/null | head -5 ;;
*) echo "usage: ispd.sh up pppoe [parent mtu] [ppp mtu]|up l2tp [mtu]|up ipoe|sessions|down"; exit 2 ;;
esac

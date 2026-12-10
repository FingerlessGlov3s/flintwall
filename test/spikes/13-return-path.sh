#!/bin/sh
# Two WANs, with the default route on WAN1. Does a connection that arrived on WAN2 get its replies
# sent back out WAN2? Reproduces the failure, then tests a fix. Runs on IPv4 and IPv6.
#
#   lan --lan0--\            /--wan1-- net (ISP 1, and the default route)
#                fw
#   srv --dmz0--/            \--wan2-- net (ISP 2)
#
# Each ISP link drops packets whose source isn't its own, as a real ISP normally would. So a reply
# on the wrong WAN really fails, and a pass means a real answer came from the right host. Which WAN
# carried it is counted from a capture on each link.
#
# Needs wireguard-tools-wg, tcpdump, conntrack-tools. See README.md.
. "$(dirname "$0")/lib.sh"
TMP=/tmp/fwt-rp.$$; mkdir -p "$TMP"

newns6() {
	newns "$1"
	ip netns exec "$1" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
}
q() { ip "-$V" -n "$@"; }

topology() {
	cleanup
	for ns in fwt-fw fwt-lan fwt-srv fwt-net; do newns6 "$ns"; done
	in_fw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	ip netns exec fwt-net sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	link fwt-fw wan1 "$W1/$W1B" fwt-net n1 "$N1/$W1B"
	link fwt-fw wan2 "$W2/$W2B" fwt-net n2 "$N2/$W2B"
	link fwt-fw lan0 "$LAN_GW/$LANB" fwt-lan l0 "$LAN/$LANB"
	link fwt-fw dmz0 "$DMZ_GW/$LANB" fwt-srv s0 "$SRV/$LANB"
	q fwt-lan route add default via "$LAN_GW"
	q fwt-srv route add default via "$DMZ_GW"
	q fwt-srv addr add "$PUBH/$HOSTB" dev s0
	q fwt-fw route add "$PUBH/$HOSTB" dev dmz0
	q fwt-fw route add default via "$N1" dev wan1
	# The outside host, reached over either link, answering from an address on neither
	q fwt-net addr add "$OUT/$HOSTB" dev lo
	q fwt-net route replace "$W1NET" dev n1 src "$OUT" 2>/dev/null
	q fwt-net route replace "$W1/$HOSTB" dev n1 src "$OUT"
	q fwt-net route replace "$W2/$HOSTB" dev n2 src "$OUT"
	q fwt-net route add "$PUBH/$HOSTB" via "$W2" dev n2 src "$OUT"
	# Each ISP refuses sources that aren't its own
	ip netns exec fwt-net nft -f - <<EOF || { echo "FATAL: ISP filter did not load, no result"; exit 2; }
table inet isp {
	chain in {
		type filter hook prerouting priority -300;
		iifname "n1" $FAM saddr != { $W1NET, $LL } counter drop
		iifname "n2" $FAM saddr != { $W2NET, $LL } counter drop
	}
}
EOF
	ip netns exec fwt-srv sh -c "while :; do echo TOKEN-SRV | nc -l -p 443 >/dev/null 2>&1; done" &
	ip netns exec fwt-net sh -c "while :; do echo TOKEN-NET | nc -l -p 8080 >/dev/null 2>&1; done" &
	sleep 0.3
}

# Routing tables per WAN, each ending in a blackhole so a dead WAN fails closed
tables() { # $1 = yes for the blackhole
	q fwt-fw route replace default via "$N1" dev wan1 table 101
	q fwt-fw route replace default via "$N2" dev wan2 table 102
	if [ "${1:-yes}" = yes ]; then
		q fwt-fw route add blackhole default metric 4000000000 table 101
		q fwt-fw route add blackhole default metric 4000000000 table 102
	fi
	q fwt-fw rule add fwmark 0x100/0xf00 lookup 101 priority 100
	q fwt-fw rule add fwmark 0x200/0xf00 lookup 102 priority 100
}

rules() { # $1 = yes for the return path rules, $2 = extra forward statements
	if [ "$1" = yes ]; then FIX='
	chain rp_pre { type filter hook prerouting priority mangle;
		ct state new iifname "wan1" ct mark set ct mark & 0xfffffff0 | 0x1
		ct state new iifname "wan2" ct mark set ct mark & 0xfffffff0 | 0x2
		ct direction reply ct mark & 0xf vmap { 1 : jump to_wan1, 2 : jump to_wan2 }
	}
	chain rp_out { type route hook output priority mangle;
		ct direction reply ct mark & 0xf vmap { 1 : jump to_wan1, 2 : jump to_wan2 }
	}
	chain to_wan1 { meta mark set meta mark & 0xfffff0ff | 0x100; }
	chain to_wan2 { meta mark set meta mark & 0xfffff0ff | 0x200; }'
	else FIX=; fi
	load_rules <<EOF
flush ruleset
table inet t {
	$FIX
	${FT:-}
	chain nat_pre { type nat hook prerouting priority dstnat;
		iifname { "wan1", "wan2" } tcp dport 8443 dnat $FAMX to $(bracket "$SRV"):443
		iifname { "wan1", "wan2" } udp dport 5353 dnat $FAMX to $(bracket "$SRV"):5353
	}
	chain forward { type filter hook forward priority 0; policy accept;
		${2:-}
	}
	chain nat_post { type nat hook postrouting priority srcnat;
		oifname { "wan1", "wan2" } $FAM saddr $LANNET masquerade
	}
}
EOF
}
bracket() { case "$1" in *:*) echo "[$1]" ;; *) echo "$1" ;; esac; }

cap() { # dev file: start a capture in the ISP's namespace
	ip netns exec fwt-net tcpdump --immediate-mode -nn -U -i "$1" -w "$2" >/dev/null 2>&1 & echo $!
}
count() { tcpdump -nn -r "$1" "$2" 2>/dev/null | wc -l; }
caps_on() { # Waits for both to be running: a capture that starts late misses the first packets
	rm -f "$TMP/1" "$TMP/2"
	C1=$(cap n1 "$TMP/1"); C2=$(cap n2 "$TMP/2")
	n=0; while [ "$n" -lt 50 ] && { [ ! -s "$TMP/1" ] || [ ! -s "$TMP/2" ]; }; do sleep 0.1; n=$((n + 1)); done
	sleep 1
}
caps_off() { sleep 0.3; kill "$C1" "$C2" 2>/dev/null; wait "$C1" "$C2" 2>/dev/null; }
# outside: connect from the outside host, printing what came back
outside() { ip netns exec fwt-net sh -c "echo x | nc -w 2 $1 $2 2>/dev/null"; }
inside() { ip netns exec fwt-lan sh -c "echo x | nc -w 2 $* 2>/dev/null"; }

run_family() {
	V=$1 FAM=$2 FAMX=$2 LL=$3 W1=$4 N1=$5 W1B=$6 W1NET=$7 W2=$8 N2=$9; shift 9
	W2B=$1 W2NET=$2 LAN_GW=$3 LAN=$4 LANB=$5 LANNET=$6 DMZ_GW=$7 SRV=$8 PUBH=$9; shift 9
	HOSTB=$1 OUT=$2 PFX=$3 PFX_GW=$4 PFX_HOST=$5 PFXB=$6 NAME=$7
	echo "================ $NAME ================"

	echo "---- Without a fix: the failure, reproduced"
	topology; rules no
	caps_on; a=$(outside "$W1" 8443); b=$(outside "$W2" 8443); caps_off
	[ "$a" = TOKEN-SRV ] && pass "control: the port forward works on WAN1, the default route" || fail "the port forward doesn't work on WAN1, so nothing below means anything"
	wrong=$(count "$TMP/1" "src host $W2")
	echo "port forward on WAN2 answered: '${b:-nothing}'. Packets from WAN2's address on WAN1: $wrong"
	[ -z "$b" ] && [ "$wrong" -gt 0 ] && pass "reproduced: the reply left by WAN1 with WAN2's address, and the ISP dropped it" || fail "the failure didn't reproduce, so this test proves nothing"

	echo "---- With the return path pinned"
	topology; tables yes; rules yes
	caps_on; a=$(outside "$W1" 8443); b=$(outside "$W2" 8443); caps_off
	[ "$a" = TOKEN-SRV ] && pass "port forward on WAN1 answered by the server" || fail "port forward on WAN1: '$a'"
	[ "$b" = TOKEN-SRV ] && pass "port forward on WAN2 answered by the server" || fail "port forward on WAN2: '$b'"
	n=$(count "$TMP/2" "src host $W2"); w=$(count "$TMP/1" "src host $W2"); echo "WAN2's address: $n packets on WAN2, $w on WAN1"
	[ "$n" -gt 0 ] && [ "$w" = 0 ] && pass "every reply from WAN2's address left by WAN2" || fail "$w replies left by the wrong WAN"

	echo "---- Both WANs at once, to the same server"
	for p in 5000 5002; do
		ip netns exec fwt-srv sh -c "(echo TOKEN-LONG; sleep 3) | nc -l -p $p >/dev/null 2>&1" &
		in_fw nft add rule inet t nat_pre iifname '{ "wan1", "wan2" }' tcp dport $((p + 1)) dnat $FAMX to "$(bracket "$SRV"):$p"
	done
	sleep 0.3
	caps_on
	outside "$W1" 5001 >"$TMP/a1" &
	A=$!; outside "$W2" 5003 >"$TMP/a2" &
	B=$!; wait "$A" "$B"; caps_off
	grep -q TOKEN "$TMP/a1" && grep -q TOKEN "$TMP/a2" && pass "two connections held open, one on each WAN" || fail "concurrent connections: '$(cat "$TMP/a1")' and '$(cat "$TMP/a2")'"
	[ "$(count "$TMP/1" "src host $W2")" = 0 ] && [ "$(count "$TMP/2" "src host $W1")" = 0 ] && pass "neither crossed to the other WAN" || fail "a reply crossed WANs"

	echo "---- Not only NAT: a routed public host behind WAN2"
	caps_on
	ip netns exec fwt-net ping "-$V" -c 3 -i 0.2 -W 1 -q "$PUBH" >/dev/null 2>&1 && r=ok || r=
	x=$(outside "$PUBH" 443); caps_off
	[ "$r" = ok ] && pass "ping to the routed host is answered" || fail "ping to the routed host failed"
	[ "$x" = TOKEN-SRV ] && pass "TCP to the routed host is answered by it" || fail "TCP to the routed host: '$x'"
	[ "$(count "$TMP/1" "src host $PUBH")" = 0 ] && [ "$(count "$TMP/2" "src host $PUBH")" -gt 0 ] && pass "its replies left by WAN2, with no NAT involved" || fail "the routed host's replies took the wrong WAN"

	echo "---- ICMP errors belonging to a connection"
	caps_on; ip netns exec fwt-net sh -c "echo x | nc -u -w 1 $W2 5353 >/dev/null 2>&1"; caps_off
	n=$(tcpdump -nn -r "$TMP/2" 2>/dev/null | grep -ciE 'unreachable'); w=$(tcpdump -nn -r "$TMP/1" 2>/dev/null | grep -ciE 'unreachable')
	echo "port unreachable: $n on WAN2, $w on WAN1"
	[ "$n" -gt 0 ] && [ "$w" = 0 ] && pass "the error for a closed port left by WAN2" || fail "the ICMP error took the wrong WAN"

	echo "---- The router's own services on WAN2's address"
	in_fw sh -c 'while :; do echo TOKEN-FW | nc -l -p 2222 >/dev/null 2>&1; done' &
	sleep 0.3
	caps_on
	ip netns exec fwt-net ping "-$V" -c 3 -i 0.2 -W 1 -q "$W2" >/dev/null 2>&1 && r=ok || r=
	x=$(outside "$W2" 2222); caps_off
	[ "$r" = ok ] && pass "ping to WAN2's address is answered" || fail "ping to WAN2's address failed"
	[ "$x" = TOKEN-FW ] && pass "TCP to the router on WAN2's address is answered" || fail "TCP to the router: '$x'"
	[ "$(count "$TMP/1" "src host $W2")" = 0 ] && pass "the router's own replies left by WAN2" || fail "the router's own replies took WAN1"

	echo "---- WireGuard listening on WAN2's address"
	wg_test() { # prints ok if the tunnel passes traffic
		ip -n fwt-fw link add wg0 type wireguard
		ip -n fwt-net link add wg1 type wireguard
		for k in hub peer; do wg genkey >"$TMP/$k"; wg pubkey <"$TMP/$k" >"$TMP/$k.pub"; done
		ip netns exec fwt-fw wg set wg0 listen-port 51820 private-key "$TMP/hub" peer "$(cat "$TMP/peer.pub")" allowed-ips 10.77.0.2/32,fd77::2/128
		ip netns exec fwt-net wg set wg1 private-key "$TMP/peer" peer "$(cat "$TMP/hub.pub")" allowed-ips 10.77.0.0/24,fd77::/64 endpoint "$(bracket "$W2"):51820"
		ip -n fwt-fw addr add 10.77.0.1/24 dev wg0; ip -n fwt-fw addr add fd77::1/64 dev wg0 nodad; ip -n fwt-fw link set wg0 up
		ip -n fwt-net addr add 10.77.0.2/24 dev wg1; ip -n fwt-net addr add fd77::2/64 dev wg1 nodad; ip -n fwt-net link set wg1 up
		ip netns exec fwt-net ping -c 3 -i 0.5 -W 2 -q 10.77.0.1 >/dev/null 2>&1 && ip netns exec fwt-net ping -6 -c 2 -i 0.5 -W 2 -q fd77::1 >/dev/null 2>&1
	}
	if wg_test; then pass "a tunnel to a listener on WAN2's address comes up and passes IPv4 and IPv6"
	else fail "the tunnel doesn't work on WAN2's address"; fi
	topology; rules no
	if wg_test; then
		if [ "$V" = 4 ]; then echo "NOTE: on IPv4 the tunnel works with no fix: WireGuard answers by the interface a packet arrived on"
		else fail "control: the tunnel worked with no fix, so this proves nothing"; fi
	else
		if [ "$V" = 6 ]; then pass "control: on IPv6, without the fix, that tunnel doesn't come up, so WireGuard needs this as well"
		else echo "NOTE: on IPv4 the tunnel failed with no fix"; fi
	fi

	echo "---- Traffic started on the LAN is left alone"
	topology; tables yes; rules yes
	caps_on; x=$(inside "$OUT" 8080); caps_off
	[ "$x" = TOKEN-NET ] && pass "a LAN host reaches the internet" || fail "LAN outbound: '$x'"
	[ "$(count "$TMP/1" "src host $W1")" -gt 0 ] && [ "$(count "$TMP/2" "src host $W2")" = 0 ] && pass "it follows the default route, WAN1" || fail "LAN outbound took the wrong WAN"
	in_fw conntrack -L -f "ipv$V" 2>/dev/null | grep -F "$LAN" | grep -q 'mark=[1-9]' && fail "a LAN connection got a WAN mark" || pass "a LAN connection has no WAN mark"

	echo "---- WAN2 dies during a connection"
	wan2_down() { # prints how many packets from the routed host leaked out WAN1 after WAN2 went down
		# The server keeps sending, as nothing more can arrive once the link is gone
		ip netns exec fwt-srv sh -c "(while :; do echo data; sleep 0.2; done) | nc -l -p 6001 >/dev/null 2>&1" >/dev/null 2>&1 &
		sleep 0.3
		caps_on
		ip netns exec fwt-net sh -c "nc -w 7 $PUBH 6001 >/dev/null 2>&1" >/dev/null 2>&1 &
		sleep 1.5
		q fwt-fw link set wan2 down 2>/dev/null
		sleep 5; caps_off
		count "$TMP/1" "src host $PUBH"
	}
	topology; tables no; rules yes
	n=$(wan2_down); echo "with no blackhole: $n packets"
	[ "$n" -gt 0 ] && pass "control: with no blackhole, replies leak out WAN1 with WAN2's addresses" || fail "control: no leak, so this proves nothing"
	topology; tables yes; rules yes
	n=$(wan2_down); echo "with a blackhole: $n packets"
	[ "$n" = 0 ] && pass "with a blackhole in its table, a dead WAN2 leaks nothing out WAN1" || fail "$n packets leaked out WAN1"
	if [ "$V" = 6 ]; then
		q fwt-fw addr show dev wan2 scope global | grep -q "$W2" && echo "NOTE: IPv6 address kept across link down" || echo "FINDING: taking a link down removes its global IPv6 addresses"
		q fwt-fw link set wan2 up
		q fwt-fw addr show dev wan2 scope global | grep -q "$W2" && echo "NOTE: the address came back" || echo "FINDING: bringing it back up doesn't restore them"
		topology; tables yes; rules yes
		in_fw sysctl -qw net.ipv6.conf.wan2.keep_addr_on_down=1
		q fwt-fw link set wan2 down
		q fwt-fw addr show dev wan2 scope global | grep -q "$W2" && pass "with keep_addr_on_down=1 the address stays through link down" || fail "keep_addr_on_down=1 didn't keep the address"
	fi
	q fwt-fw link set wan2 up
	sleep 0.5
	q fwt-fw route replace default via "$N2" dev wan2 table 102
	x=$(outside "$W2" 8443)
	[ "$x" = TOKEN-SRV ] && pass "new connections work once WAN2 is back and its route is restored" || fail "after WAN2 returned: '$x'"

	echo "---- Flow offload"
	topology; tables yes
	FT='flowtable ft { hook ingress priority 0; devices = { wan1, wan2, dmz0 }; }'
	rules yes 'meta l4proto tcp ct state established flow add @ft'
	FT=
	ip netns exec fwt-srv sh -c "(head -c 30000000 /dev/zero; sleep 2) | nc -l -p 6000 >/dev/null 2>&1" &
	in_fw nft add rule inet t nat_pre iifname '{ "wan1", "wan2" }' tcp dport 6000 dnat $FAMX to "$(bracket "$SRV"):6000"
	sleep 0.3
	caps_on
	outside "$W2" 6000 >"$TMP/big" &
	O=$!; off=0; n=0
	while [ "$n" -lt 12 ]; do
		sleep 0.2; c=$(in_fw conntrack -L -f "ipv$V" 2>/dev/null | grep -c OFFLOAD)
		[ "$c" -gt "$off" ] && off=$c
		n=$((n + 1))
	done
	[ "$off" = 0 ] && in_fw conntrack -L -f "ipv$V" 2>/dev/null | grep 6000 | cut -c1-170
	wait "$O"; caps_off
	got=$(wc -c <"$TMP/big"); echo "offloaded entries during transfer: $off. Bytes received: $got"
	[ "$off" -gt 0 ] && pass "the transfer really was offloaded" || echo "NOTE: not seen as offloaded, so this says nothing about offload"
	[ "$got" -gt 1000000 ] && pass "an offloaded connection on WAN2 carries data" || fail "only $got bytes received"
	[ "$(count "$TMP/1" "src host $W2")" = 0 ] && pass "offloaded packets stayed on WAN2" || fail "offloaded packets took WAN1"

	echo "---- A LAN using WAN2's own addresses, as with a delegated prefix"
	source_prefix() {
		q fwt-fw addr add "$PFX_GW/$PFXB" dev lan0
		q fwt-lan addr add "$PFX_HOST/$PFXB" dev l0
		q fwt-net route add "$PFX/$PFXB" via "$W2" dev n2
		load_rules <<EOF
flush ruleset
table inet t {
	chain forward {
		type filter hook forward priority 0; policy accept;
	}
}
EOF
	}
	topology; source_prefix
	x=$(ip netns exec fwt-lan sh -c "echo x | nc -w 2 -s $PFX_HOST $OUT 8080 2>/dev/null")
	[ -z "$x" ] && pass "control: with no source rule it follows the default route, and WAN1's ISP drops it" || fail "control: it worked with no rule, so this proves nothing"
	topology; source_prefix; tables yes
	# Suppressing the default keeps this host's traffic to other local networks on them
	q fwt-fw rule add from "$PFX/$PFXB" lookup main suppress_prefixlength 0 priority 90
	q fwt-fw rule add from "$PFX/$PFXB" lookup 102 priority 91
	caps_on; x=$(ip netns exec fwt-lan sh -c "echo x | nc -w 2 -s $PFX_HOST $OUT 8080 2>/dev/null"); caps_off
	[ "$x" = TOKEN-NET ] && pass "with a source rule it leaves by WAN2, and is answered" || fail "source rule: '$x'"
	[ "$(count "$TMP/1" "src host $PFX_HOST")" = 0 ] && pass "nothing from that prefix on WAN1" || fail "that prefix leaked to WAN1"
	x=$(ip netns exec fwt-lan sh -c "echo x | nc -w 2 -s $PFX_HOST $SRV 443 2>/dev/null")
	[ "$x" = TOKEN-SRV ] && pass "the same host still reaches a local network directly" || fail "the source rule broke local traffic: '$x'"
	q fwt-fw rule del from "$PFX/$PFXB" lookup main suppress_prefixlength 0 priority 90
	x=$(ip netns exec fwt-lan sh -c "echo x | nc -w 2 -s $PFX_HOST $SRV 443 2>/dev/null")
	[ -z "$x" ] && pass "control: without suppressing the default, that local traffic breaks, so the rule is needed" || echo "NOTE: local traffic worked without it"

	if [ "$V" = 4 ]; then
		echo "---- Strict reverse path filtering, IPv4 only"
		topology; tables yes; rules yes
		in_fw sysctl -qw net.ipv4.conf.wan2.rp_filter=1 net.ipv4.conf.all.rp_filter=1
		x=$(outside "$W2" 8443)
		if [ -z "$x" ]; then pass "strict rp_filter on WAN2 drops the first packet, as the main table points at WAN1, so commit has to warn"
		else echo "NOTE: strict rp_filter didn't stop it"; fi
	fi
}

modprobe -a wireguard nf_flow_table nf_flow_table_inet 2>/dev/null
umask 077
run_family 4 ip 169.254.0.0/16 \
	198.51.100.1 198.51.100.2 24 198.51.100.0/24 203.0.113.1 203.0.113.2 \
	25 203.0.113.0/24 10.1.0.1 10.1.0.2 24 10.1.0.0/24 10.6.0.1 10.6.0.2 203.0.113.200 \
	32 192.0.2.99 203.0.113.128 203.0.113.129 203.0.113.130 26 IPv4
run_family 6 ip6 fe80::/10 \
	2001:db8:a1::1 2001:db8:a1::2 64 2001:db8:a1::/48 2001:db8:a2::1 2001:db8:a2::2 \
	64 2001:db8:a2::/48 2001:db8:1::1 2001:db8:1::2 64 2001:db8:1::/64 2001:db8:6::1 2001:db8:6::2 2001:db8:a2:5::5 \
	128 2001:db8:ee::99 2001:db8:a2:1:: 2001:db8:a2:1::1 2001:db8:a2:1::2 64 IPv6
rm -rf "$TMP"
results

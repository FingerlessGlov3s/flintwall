#!/bin/sh
# Can a connection record say what mangle did to it, with real values? And does clamping work
# in both directions? Runs on IPv4 and IPv6. Each logged value is checked against a capture at
# the far end, so the log can't simply agree with itself.
#
#   client --lan0-- fw --wan0-- server      wan0 has MTU 1420, like a tunnel or PPPoE
#
# Needs the connlog binary beside this script. See README.md.
. "$(dirname "$0")/lib.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=/tmp/fwt-mangle.$$

MTU=1420

setup() {
	cleanup
	for ns in fwt-fw fwt-client fwt-net; do
		newns "$ns"
		ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
	done
	in_fw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	link fwt-fw lan0 "$FW_LAN/$BITS" fwt-client c0 "$CLIENT/$BITS"
	link fwt-fw wan0 "$FW_WAN/$BITS" fwt-net n0 "$SERVER/$BITS"
	ip "-$V" -n fwt-client route add default via "$FW_LAN"
	ip "-$V" -n fwt-net route add default via "$FW_WAN"
	in_fw ip link set wan0 mtu $MTU
	for p in 8081 8082 8083; do
		ip netns exec fwt-net sh -c "while :; do echo hello | nc -l -p $p >/dev/null 2>&1; done" &
	done
	sleep 0.3
}

# rules: the mangle statements in forward, plus an allow rule that logs
rules() {
	load_rules <<EOF
flush ruleset
table inet t {
	chain mangle_pre { type filter hook prerouting priority mangle;
		$PRE
	}
	chain mangle_fwd { type filter hook forward priority mangle;
		$1
	}
	chain forward { type filter hook forward priority 0; policy accept;
		ct state new log group 5 prefix "rule=allow"
	}
}
EOF
}

# capture ns dev port file: runs until stopped
capture() { ip netns exec "$1" tcpdump --immediate-mode -nn -U -i "$2" -w "$4" "tcp port $3" >/dev/null 2>&1 & echo $!; }
# wire file flag: the IP header and TCP line of the first packet with that flag
wire() { tcpdump -nn -v -r "$1" 2>/dev/null | grep -B1 -F "Flags [$2]," | head -2; }
# Only the line with the flag. IPv6 prints one line per packet, so any context is another packet.
mss_of() { tcpdump -nn -v -r "$1" 2>/dev/null | grep -F "Flags [$2]," | grep -o 'mss [0-9]*' | head -1 | cut -d' ' -f2; }
connect() { ip netns exec fwt-client sh -c "echo x | nc -w 2 $SERVER_N $1 >/dev/null 2>&1"; }
rec() { grep -F "$DSTP$1\"" "$OUT"; }
rec_has() { rec "$1" | grep -qF "$2"; }

run_flow() { # port; leaves client and server captures in $OUT.c and $OUT.s
	C=$(capture fwt-client c0 "$1" "$OUT.c"); S=$(capture fwt-net "${SIF:-n0}" "$1" "$OUT.s")
	sleep 0.7; connect "$1"; sleep 0.7
	kill "$C" "$S" 2>/dev/null; wait "$C" "$S" 2>/dev/null
}

run_family() {
	V=$1 BITS=$2 FW_LAN=$3 CLIENT=$4 FW_WAN=$5 SERVER=$6 SERVER_N=$6 HDR=$7 DSTP=$8 NAME=$9
	shift 9; FW_W1=$1 NET_W1=$2
	TARGET=$((MTU - HDR)); FULL=$((1500 - HDR))
	echo "================ $NAME: clamp target $TARGET, normal MSS $FULL ================"
	PRE=""
	if [ "$V" = 4 ]; then DSCP="ip dscp set ef"; TTL="ip ttl set 33"; HOPW=ttl; TOSW=tos
	else DSCP="ip6 dscp set ef"; TTL="ip6 hoplimit set 33"; HOPW=hlim; TOSW=class; fi
	SA='tcp flags & (syn | rst) == syn'

	echo "---- rt mtu in both directions, on ordinary routing"
	setup
	rules "oifname \"wan0\" $SA log group 5 prefix \"mangle=clamp-out before\" tcp option maxseg size set rt mtu log group 5 prefix \"mangle=clamp-out after\"
		iifname \"wan0\" $SA log group 5 prefix \"mangle=clamp-in before\" tcp option maxseg size set rt mtu log group 5 prefix \"mangle=clamp-in after\""
	run_flow 8081
	a=$(mss_of "$OUT.s" S); b=$(mss_of "$OUT.c" S.)
	echo "on the wire: SYN at the server $a, SYN-ACK at the client $b"
	[ "$a" = "$TARGET" ] && pass "rt mtu clamps the SYN leaving wan0 to $TARGET" || fail "SYN reached the server with MSS $a, expected $TARGET"
	[ "$b" = "$TARGET" ] && pass "rt mtu clamps the SYN-ACK arriving on wan0 too, as the kernel also looks up the route back to the sender" || fail "SYN-ACK reached the client with MSS $b, expected $TARGET"

	echo "---- Policy routing, as with a VPN: the small link is only in another table"
	policy_setup() {
		setup
		in_fw ip link set wan0 mtu 1500
		link fwt-fw wan1 "$FW_W1/$BITS" fwt-net n1 "$NET_W1/$BITS"
		in_fw ip link set wan1 mtu $MTU
		ip "-$V" -n fwt-fw rule add from "$CLIENT" lookup 100
		ip "-$V" -n fwt-fw route add "$SERVER" via "$NET_W1" dev wan1 table 100
		ip "-$V" -n fwt-net route add "$CLIENT" via "$FW_W1" dev n1
	}
	policy_setup
	rules "oifname \"wan1\" $SA tcp option maxseg size set rt mtu
		iifname \"wan1\" $SA tcp option maxseg size set rt mtu"
	SIF=n1 run_flow 8081
	a=$(mss_of "$OUT.s" S); b=$(mss_of "$OUT.c" S.)
	echo "on the wire: SYN at the server $a, SYN-ACK at the client $b"
	[ "$a" = "$TARGET" ] && pass "control: the SYN takes the small link and is clamped" || fail "SYN reached the server with $a, so the policy route isn't in use"
	if [ "$b" = "$TARGET" ]; then echo "NOTE: rt mtu clamped the SYN-ACK here as well"
	else echo "FINDING: with policy routing, rt mtu leaves the SYN-ACK at $b, above the $TARGET the small link can carry"; RTMTU_POLICY_GAP=1; fi
	policy_setup
	rules "oifname \"wan1\" $SA tcp option maxseg size set $TARGET
		iifname \"wan1\" $SA tcp option maxseg size set $TARGET"
	SIF=n1 run_flow 8081
	a=$(mss_of "$OUT.s" S); b=$(mss_of "$OUT.c" S.)
	echo "on the wire: SYN at the server $a, SYN-ACK at the client $b"
	[ "$a" = "$TARGET" ] && [ "$b" = "$TARGET" ] && pass "a value worked out from the interface's own MTU clamps both directions under policy routing" || fail "explicit clamp shows SYN $a and SYN-ACK $b, expected $TARGET"

	echo "---- With the arriving direction set to wan0's own limit"
	setup
	rules "oifname \"wan0\" $SA log group 5 prefix \"mangle=clamp-out before\" tcp option maxseg size set rt mtu log group 5 prefix \"mangle=clamp-out after\"
		iifname \"wan0\" $SA log group 5 prefix \"mangle=clamp-in before\" tcp option maxseg size set $TARGET log group 5 prefix \"mangle=clamp-in after\""
	in_fw "$HERE/connlog" -group 5 -for 3s >"$OUT" 2>/dev/null &
	L=$!; sleep 0.5
	run_flow 8081
	wait "$L"; rec 8081 | cut -c1-260
	a=$(mss_of "$OUT.s" S); b=$(mss_of "$OUT.c" S.)
	echo "on the wire: SYN at the server $a, SYN-ACK at the client $b"
	[ "$a" = "$TARGET" ] && [ "$b" = "$TARGET" ] && pass "both directions clamped to $TARGET on the wire" || fail "wire shows SYN $a and SYN-ACK $b, expected $TARGET"
	rec_has 8081 "clamp-out mss $FULL>$a" && pass "the record says clamp-out lowered the SYN from $FULL to $a, as captured" || fail "the record's SYN clamp doesn't match the wire"
	rec_has 8081 "clamp-in reply mss $FULL>$b" && pass "the record says clamp-in lowered the SYN-ACK from $FULL to $b, as captured" || fail "the record's SYN-ACK clamp doesn't match the wire"
	rec_has 8081 '"syn_ack_ms":' && pass "the SYN-ACK joined the same record: $(rec 8081 | grep -o '"syn_ack_ms":[0-9.]*') after the start" || fail "the SYN-ACK wasn't joined"

	echo "---- A client already below the limit: the clamp only ever lowers"
	setup
	ip "-$V" -n fwt-client route replace default via "$FW_LAN" advmss 1200
	rules "oifname \"wan0\" $SA log group 5 prefix \"mangle=clamp-out before\" tcp option maxseg size set rt mtu log group 5 prefix \"mangle=clamp-out after\""
	in_fw "$HERE/connlog" -group 5 -for 3s >"$OUT" 2>/dev/null &
	L=$!; sleep 0.5
	run_flow 8081
	wait "$L"
	a=$(mss_of "$OUT.s" S)
	[ "$a" = 1200 ] && pass "1200 reached the server unchanged" || fail "the server saw $a, expected 1200"
	rec_has 8081 "clamp-out mss 1200 unchanged" && pass "the record says the clamp matched, and changed nothing" || fail "the record implies a clamp that didn't happen"

	echo "---- Other mangle actions, with a control connection that matches none"
	setup
	PRE='ct state new tcp dport 8082 log group 5 prefix "mangle=route-vpn before" meta mark set 0x40 log group 5 prefix "mangle=route-vpn after"'
	rules "ct state new tcp dport 8082 log group 5 prefix \"mangle=voice before\" $DSCP log group 5 prefix \"mangle=voice after\"
		ct state new tcp dport 8082 log group 5 prefix \"mangle=hops before\" $TTL log group 5 prefix \"mangle=hops after\"
		ct state new tcp dport 8082 log group 5 prefix \"mangle=tag before\" ct mark set 0x20 log group 5 prefix \"mangle=tag after\""
	in_fw "$HERE/connlog" -group 5 -for 5s >"$OUT" 2>/dev/null &
	L=$!; sleep 0.5
	run_flow 8082
	cp "$OUT.s" "$OUT.s2"
	run_flow 8083
	wait "$L"; rec 8082 | cut -c1-300
	w=$(wire "$OUT.s2" S); echo "on the wire: $(echo "$w" | head -1 | cut -c1-70)"
	echo "$w" | grep -qE "$TOSW 0xb8" && rec_has 8082 'dscp 0>46' && pass "DSCP: the record says 46, and the wire shows it" || fail "DSCP doesn't match the wire"
	echo "$w" | grep -qE "$HOPW 33" && rec_has 8082 '>33' && pass "TTL or hop limit: the record says 33, and the wire shows it" || fail "TTL or hop limit doesn't match the wire"
	rec_has 8082 'route-vpn mark 0>0x40' || rec_has 8082 'route-vpn mark 0x0>0x40' && pass "the routing mark from prerouting is in the same record" || fail "routing mark missing"
	rec_has 8082 'tag ct-mark 0>0x20' || rec_has 8082 'tag ct-mark 0x0>0x20' && pass "the connection mark is in the record" || fail "connection mark missing"
	rec 8083 | grep -q '"mangle"' && fail "a connection no mangle rule matched claims a change" || pass "the control connection has no mangle entry"
	rec 8083 | grep -q 'rule=allow' && pass "the control connection does have a record, so that absence means something" || fail "control has no record"
}

modprobe -a nfnetlink_log nf_conntrack_netlink 2>/dev/null
RTMTU_POLICY_GAP=
run_family 4 24 192.0.2.1 192.0.2.2 198.51.100.1 198.51.100.2 40 '"dst":"198.51.100.2:' IPv4 203.0.113.1 203.0.113.2
run_family 6 64 2001:db8:1::1 2001:db8:1::2 2001:db8:50::1 2001:db8:50::2 60 '"dst":"[2001:db8:50::2]:' IPv6 2001:db8:4::1 2001:db8:4::2
[ -n "$RTMTU_POLICY_GAP" ] && echo "FINDING STANDS: under policy routing, clamp-to-pmtu needs the interface's own MTU"
rm -f "$OUT" "$OUT".*
results

#!/bin/sh
# Which offloaded flows came in on which interface, so a zone change can end only the flows of the
# interface that moved (A-2002)? Checks, on IPv4 and IPv6:
#
#   1. The flowtable's own entries hold the devices, but nothing here dumps them: conntrack shows the
#      offload bit and no device, and nft lists a flowtable's devices, not its flows.
#   2. A device can't be in two flowtables of one table, so a flowtable per interface can't carry a
#      flow between two of them.
#   3. A dynamic set keyed by ct id . ct original proto-src . ct original proto-dst . meta iif . meta oif, updated by its own rule just above the
#      flow add line, records each offloaded flow's interfaces: the record's id is conntrack's id
#      for the flow, and its interfaces are the ones the flow uses (lan0's flow names lan0 and not
#      lan1: the control).
#      Each record holds a connection count, as connection-limit's sets do, so the kernel's set
#      garbage collection drops it when its connection is gone: it lives exactly as long as the flow,
#      with no timeout to outlive or fall short of it (check 7).
#   4. With the set full the update fails and the flow is still offloaded, by the line below, and has
#      no record: so a purge must treat a flow with no record as one that may use any interface.
#   7. A record goes when its connection does: deleted from conntrack, the records go within seconds,
#      while the other flow's records stay (the control).
#   6. How long reading a set of 65,536 records takes, as a purge would (nft -j list set).
#   5. What the record costs: with offload off, so every packet of a stream passes the line, the
#      stream's rate with the update and without it (an upper bound: offloaded, a flow passes the
#      line a packet or two before the flowtable takes it).
#
#   c0 --lan0-- fw --wan0-- net
#   c1 --lan1--
#
# Run as root, with iperf3 for check 5. See README.md.
. "$(dirname "$0")/lib.sh"

topology() {
	cleanup
	for ns in fwt-fw fwt-c0 fwt-c1 fwt-net; do newns "$ns"; done
	in_fw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	link fwt-fw lan0 10.1.0.1/24 fwt-c0 c0 10.1.0.2/24
	link fwt-fw lan1 10.5.0.1/24 fwt-c1 c1 10.5.0.2/24
	link fwt-fw wan0 10.2.0.1/24 fwt-net n0 10.2.0.2/24
	for pair in "fwt-fw lan0 2001:db8:1::1" "fwt-c0 c0 2001:db8:1::2" "fwt-fw lan1 2001:db8:5::1" "fwt-c1 c1 2001:db8:5::2" "fwt-fw wan0 2001:db8:2::1" "fwt-net n0 2001:db8:2::2"; do
		set -- $pair
		ip -n "$1" addr add "$3/64" dev "$2" nodad
	done
	ip -n fwt-c0 route add default via 10.1.0.1
	ip -n fwt-c1 route add default via 10.5.0.1
	ip -n fwt-net route add 10.0.0.0/8 via 10.2.0.1
	ip -n fwt-c0 -6 route add default via 2001:db8:1::1
	ip -n fwt-c1 -6 route add default via 2001:db8:5::1
	ip -n fwt-net -6 route add 2001:db8::/32 via 2001:db8:2::1
}

# $1: the set's size. $2: "offload" or "none" (no flowtable line, for the cost check). $3: "record"
# or "none" (no update line).
ruleset() {
	ft='flow add @ft'
	[ "$2" = offload ] || ft='accept'
	rec="meta nfproto ipv4 meta l4proto { tcp, udp } ct state established add @r4 { ct id . ct original ip saddr . meta iif . meta oif ct count over 0 }
		meta nfproto ipv6 meta l4proto { tcp, udp } ct state established add @r6 { ct id . ct original ip6 saddr . meta iif . meta oif ct count over 0 }"
	[ "$3" = record ] || rec=''
	in_fw nft -f - <<EOF
flush ruleset
table inet t {
	flowtable ft { hook ingress priority 0; devices = { lan0, lan1, wan0 }; }
	set r4 { typeof ct id . ct original ip saddr . meta iif . meta oif; flags dynamic; size $1; }
	set r6 { typeof ct id . ct original ip6 saddr . meta iif . meta oif; flags dynamic; size $1; }
	chain forward {
		type filter hook forward priority 0; policy accept;
		$rec
		meta l4proto { tcp, udp } ct state established $ft
	}
}
EOF
}

# stream <ns> <dst> <port>: a slow long-lived TCP connection, a line every 200 ms.
stream() {
	ip netns exec "$1" sh -c "while :; do echo x; sleep 0.2; done | nc $2 $3 >/dev/null" &
}

offloaded() { # port family-flag
	in_fw conntrack -L $2 -p tcp --dport "$1" 2>/dev/null | grep -c OFFLOAD
}

ctid() { # port family-flag
	in_fw conntrack -L $2 -p tcp --dport "$1" -o id 2>/dev/null | sed -n 's/.*id=\([0-9]*\).*/\1/p' | head -1
}


topology
ip netns exec fwt-net sh -c 'for p in 6003 6004 6013 6014; do nc -lk -p $p >/dev/null & done; nc -6 -lk -p 6103 >/dev/null & nc -6 -lk -p 6104 >/dev/null &'
sleep 0.5

echo "== 2. one device in two flowtables"
in_fw nft -f - <<'EOF'
flush ruleset
table inet t2 {
	flowtable a { hook ingress priority 0; devices = { lan0, wan0 }; }
}
EOF
if in_fw nft add flowtable inet t2 b '{ hook ingress priority 0; devices = { lan1, wan0 }; }' 2>/tmp/fwt-ft2.err; then
	fail "a device was taken into a second flowtable: a flowtable per interface could work, look again"
else
	pass "a second flowtable can't take wan0: $(head -1 /tmp/fwt-ft2.err)"
fi

echo "== 3. records, IPv4 and IPv6"
ruleset 65536 offload record
stream fwt-c0 10.2.0.2 6003
stream fwt-c1 10.2.0.2 6004
stream fwt-c0 2001:db8:2::2 6103
stream fwt-c1 2001:db8:2::2 6104
sleep 4
for c in "6003 -f ipv4 lan0 lan1 r4" "6004 -f ipv4 lan1 lan0 r4" "6103 -f ipv6 lan0 lan1 r6" "6104 -f ipv6 lan1 lan0 r6"; do
	set -- $c
	port=$1; fam="$2 $3"; want=$4; other=$5; set=$6
	if [ "$(offloaded "$port" "$fam")" -lt 1 ]; then
		fail "$fam $port: not offloaded, so nothing here says anything: $(in_fw conntrack -L $fam -p tcp --dport "$port" 2>&1 | head -2)"
		continue
	fi
	id=$(ctid "$port" "$fam")
	elems=$(in_fw nft -j list set inet t "$set" | jq -c --argjson id "$id" '[.nftables[] | select(.set) | .set.elem // [] | .[] | (.elem.val // .).concat | select(.[0] == $id) | .[1:]]')
	echo "   $fam $port: ct id $id, records (source, iif, oif): $elems"
	case "$elems" in
	*"\"$want\""*) pass "$fam $port: its record names its own interface" ;;
	*) fail "$fam $port: no record names its interface" ;;
	esac
	if echo "$elems" | jq -e --arg o "$other" 'map(select(index($o))) | length > 0' >/dev/null; then
		fail "$fam $port: its record names the other LAN interface (the control)"
	else
		pass "$fam $port: its record doesn't name the other LAN interface (the control)"
	fi
done

echo "== 7. a record lives as long as its connection"
recs() { in_fw nft -j list set inet t r4 | jq -c --argjson id "$1" '[.nftables[] | select(.set) | .set.elem // [] | .[] | (.elem.val // .).concat | select(.[0] == $id)] | length'; }
id3=$(ctid 6003 "-f ipv4"); id4=$(ctid 6004 "-f ipv4")
for p in $(ip netns pids fwt-c0); do kill "$p" 2>/dev/null; done
in_fw conntrack -D -f ipv4 -p tcp --dport 6003 >/dev/null 2>&1
gone=""
for i in $(seq 1 60); do
	if [ "$(recs "$id3")" -eq 0 ]; then gone=$i; break; fi
	sleep 0.5
done
if [ -n "$gone" ]; then
	pass "the ended connection's records went within $(( gone * 5 ))00 ms"
else
	fail "the ended connection's records are still there after 30 s: $(recs "$id3")"
fi
if [ "$(recs "$id4")" -ge 1 ] && [ "$(offloaded 6004 "-f ipv4")" -ge 1 ]; then
	pass "the live flow's records stay, and it is still offloaded (the control)"
else
	fail "the live flow lost its records: $(recs "$id4")"
fi
sleep 20
if [ "$(recs "$id4")" -ge 1 ]; then
	pass "and are still there 20 s later, offloaded all the while"
else
	fail "the live flow's records went while it ran"
fi

echo "== 1. what the kernel shows of an offloaded flow"
in_fw conntrack -L -p tcp --dport 6004 2>/dev/null | head -1
in_fw nft list flowtable inet t ft | tr -s ' \t' ' ' | tr '\n' ' '; echo
if in_fw conntrack -L -p tcp --dport 6004 2>/dev/null | grep -q 'lan0\|ifindex\|iif'; then
	fail "conntrack shows a device: look again at reading it from there"
else
	pass "conntrack shows the offload bit and no device"
fi

echo "== 4. a full set"
for p in $(ip netns pids fwt-c0) $(ip netns pids fwt-c1); do kill "$p" 2>/dev/null; done
in_fw conntrack -F 2>/dev/null
ruleset 1 offload record
stream fwt-c0 10.2.0.2 6013
sleep 1.5
stream fwt-c1 10.2.0.2 6014
sleep 2
n=$(in_fw nft -j list set inet t r4 | jq '[.nftables[] | select(.set) | .set.elem // [] | .[]] | length')
off=$(( $(offloaded 6013 "-f ipv4") + $(offloaded 6014 "-f ipv4") ))
echo "   records $n, offloaded $off"
if [ "$n" -le 1 ] && [ "$off" -eq 2 ]; then
	pass "with the set full, the second flow is offloaded anyway and has no record"
else
	fail "a full set: records $n, offloaded $off (want at most 1 and 2)"
fi
for p in $(ip netns pids fwt-c0) $(ip netns pids fwt-c1); do kill "$p" 2>/dev/null; done

echo "== 5. cost, offload off, every packet on the line"
if command -v iperf3 >/dev/null; then
	ip netns exec fwt-net iperf3 -s -D -1 >/dev/null 2>&1
	for mode in none record none record; do
		ruleset 65536 none "$mode"
		in_fw conntrack -F 2>/dev/null
		ip netns exec fwt-net iperf3 -s -D -1 >/dev/null 2>&1; sleep 0.3
		for fam in 10.2.0.2 2001:db8:2::2; do
			ip netns exec fwt-net iperf3 -s -D -1 >/dev/null 2>&1; sleep 0.3
			r=$(ip netns exec fwt-c0 iperf3 -c "$fam" -t 5 -J 2>/dev/null | jq '.end.sum_received.bits_per_second / 1e9 * 100 | floor / 100')
			echo "   update line: $mode, to $fam: $r Gbit/s"
		done
	done
	pass "measured (no threshold: compare the lines)"
else
	echo "   iperf3 not installed: cost not measured"
fi

echo "== 6. reading 65,536 records"
ruleset 65536 offload record
awk 'BEGIN { printf "add element inet t r4 { "; for (i = 1; i <= 65536; i++) printf "%s%d . 10.%d.%d.2 . \"lan0\" . \"wan0\"", (i > 1 ? ", " : ""), i, int(i / 256) % 256, i % 256; print " }" }' > /tmp/fwt-elems.nft
before=$(awk '/^Slab:/ {print $2}' /proc/meminfo)
if in_fw nft -f /tmp/fwt-elems.nft 2>/tmp/fwt-elems.err; then
	after=$(awk '/^Slab:/ {print $2}' /proc/meminfo)
	echo "   kernel slab grew by $(( after - before )) kB for 65,536 records (rough: other slab use moves too)"
	start=$(date +%s%N)
	n=$(in_fw nft -j list set inet t r4 | jq '[.nftables[] | select(.set) | .set.elem // [] | .[]] | length')
	end=$(date +%s%N)
	echo "   $n records read in $(( (end - start) / 1000000 )) ms (nft -j and jq)"
	pass "read"
else
	fail "loading records by hand: $(head -1 /tmp/fwt-elems.err)"
fi

results

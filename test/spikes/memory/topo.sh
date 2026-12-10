# Sourced. The firewall path for rules and conntrack:
#
#   fwt-ctgen (made-up sources) -- ctg0 [ main namespace, the firewall ] cts0 -- fwt-ctsink (drops all)
#
# The firewall is the main namespace, because that's where conntrack and the appliance's rules are.
# eth0 is management only, and the ruleset drops anything forwarded to it.
CTG_MAC=
ct_topo() {
	ip netns list | grep -q '^fwt-ctgen' && return 0
	ip netns add fwt-ctgen
	ip netns add fwt-ctsink
	ip -n fwt-ctgen link set lo up
	ip -n fwt-ctsink link set lo up
	ip link add ctg0 type veth peer name g0 netns fwt-ctgen
	ip link add cts0 type veth peer name s0 netns fwt-ctsink
	ip addr add 10.66.0.1/16 dev ctg0
	ip addr add 2001:db8:66::1/64 dev ctg0 nodad
	ip addr add 203.0.113.1/24 dev cts0
	ip addr add 2001:db8:ee::1/64 dev cts0 nodad
	ip link set ctg0 up
	ip link set cts0 up
	ip -n fwt-ctgen addr add 10.66.0.2/16 dev g0
	ip -n fwt-ctgen addr add 2001:db8:66::2/64 dev g0 nodad
	ip -n fwt-ctgen link set g0 up
	ip -n fwt-ctgen route add default via 10.66.0.1
	ip -n fwt-ctgen -6 route add default via 2001:db8:66::1
	ip -n fwt-ctsink addr add 203.0.113.2/24 dev s0
	ip -n fwt-ctsink addr add 2001:db8:ee::2/64 dev s0 nodad
	ip -n fwt-ctsink link set s0 up
	# Traffic from the generator needs a way back on IPv6, where there is no NAT
	ip -n fwt-ctsink -6 route add 2001:db8:66::/64 via 2001:db8:ee::1
	# Forwarding is off in the sink, and these aren't its addresses, so it drops them and says nothing
	ip route add 198.51.100.128/25 via 203.0.113.2
	ip -6 route add 2001:db8:77::/64 via 2001:db8:ee::2
	# First members of the big sets, for the check that the set really drops them
	ip route add 10.0.0.0/24 via 203.0.113.2
	ip -6 route add 2001:db8:a000:0::/64 via 2001:db8:ee::2
	sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	sysctl -qw net.ipv4.conf.ctg0.rp_filter=0 net.ipv4.conf.all.rp_filter=0
}
ct_topo_down() {
	ip link del ctg0 2>/dev/null
	ip link del cts0 2>/dev/null
	ip netns del fwt-ctgen 2>/dev/null
	ip netns del fwt-ctsink 2>/dev/null
	sysctl -qw net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0
}

# Sends flows until the table holds n entries. The table can't hold more than nf_conntrack_max.
ct_fill_to() { # n [v6 percent]
	target=$1
	mac=$(cat /sys/class/net/ctg0/address)
	seed=${CT_SEED:-1}
	tries=0
	while [ "$(cat /proc/sys/net/netfilter/nf_conntrack_count)" -lt "$target" ] && [ "$tries" -lt 40 ]; do
		have=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
		send=$((target - have))
		[ "$send" -lt 1000 ] && send=1000
		ip netns exec fwt-ctgen "$MEMTOOL" ctfill -if g0 -dst-mac "$mac" -count "$send" -rate "${CT_RATE:-30000}" -v6-percent "${2:-30}" \
			-src4 10.66.128.0/17 -dst4 198.51.100.128/25 -src6 2001:db8:66::/64 -dst6 2001:db8:77::/64 -seed "$seed" >/dev/null
		seed=$((seed + 1))
		tries=$((tries + 1))
		sleep 1
	done
	CT_SEED=$seed
}

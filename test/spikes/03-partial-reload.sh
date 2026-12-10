#!/bin/sh
# Can one chain be replaced atomically, leaving set contents, named counters, other chains and
# conntrack entries alone? Does traffic carry on during repeated reloads?
#
#   client --lan0-- fw --wan0-- net
#
# Run as root. See README.md.
. "$(dirname "$0")/lib.sh"

for ns in fwt-fw fwt-client fwt-net; do newns "$ns"; done
in_fw sysctl -qw net.ipv4.ip_forward=1
link fwt-fw lan0 10.1.0.1/24 fwt-client c0 10.1.0.2/24
link fwt-fw wan0 10.2.0.1/24 fwt-net n0 10.2.0.2/24
ip -n fwt-client route add default via 10.1.0.1
ip -n fwt-net route add 10.1.0.0/24 via 10.2.0.1

load_rules <<'EOF'
flush ruleset
table inet t {
	set dyn { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }
	counter r1 { }
	counter other { }
	chain forward { type filter hook forward priority 0; policy drop;
		iifname "lan0" oifname "wan0" jump pair_a
		iifname "wan0" oifname "lan0" jump pair_b
	}
	chain pair_a { ct state established,related accept; ct state new counter name r1 accept; }
	chain pair_b { ct state established,related counter name other accept; }
}
EOF

# A dynamic element, as a feed or an addon would add at runtime
in_fw nft add element inet t dyn '{ 198.51.100.7 }'

ip netns exec fwt-client ping -i 0.05 -c 300 10.2.0.2 >/tmp/fwt-ping.$$ 2>&1 &
P=$!
sleep 2
idx_before=$(in_fw cat /sys/class/net/wan0/ifindex)
r1_before=$(packets r1)
other_before=$(packets other)
ct_before=$(in_fw conntrack -L 2>/dev/null | grep -c '10\.2\.0\.2')

# Replace pair_a twenty times, in single transactions, with a harmless change each time
i=0
ok=0
while [ "$i" -lt 20 ]; do
	if in_fw nft -f - <<EOF
flush chain inet t pair_a
add rule inet t pair_a ct state established,related accept
add rule inet t pair_a ip daddr 192.0.2.$i drop comment "revision $i"
add rule inet t pair_a ct state new counter name r1 accept
EOF
	then ok=$((ok + 1)); fi
	i=$((i + 1))
	sleep 0.1
done
wait "$P"

[ "$ok" -eq 20 ] && pass "all 20 transactions applied" || fail "only $ok of 20 transactions applied"

in_fw nft list set inet t dyn | grep -q '198.51.100.7' && pass "dynamic set entry survived" || fail "dynamic set entry was lost"
in_fw nft list set inet t dyn | grep -q '192.0.2.0/24' && pass "static set entry survived" || fail "static set entry was lost"

r1_after=$(packets r1); other_after=$(packets other)
echo "r1 $r1_before -> $r1_after, other chain's counter $other_before -> $other_after"
[ "$r1_after" -ge "$r1_before" ] && pass "named counter kept its value" || fail "named counter was reset"
[ "$other_after" -gt "$other_before" ] && pass "the untouched chain kept counting" || fail "the untouched chain stopped counting"

idx_after=$(in_fw cat /sys/class/net/wan0/ifindex)
[ "$idx_before" = "$idx_after" ] && pass "interface unchanged" || fail "interface was recreated"

# The ping flow ran through every reload. Its conntrack entry must be the same flow
ct_after=$(in_fw conntrack -L 2>/dev/null | grep -c '10\.2\.0\.2')
[ "$ct_before" -gt 0 ] && [ "$ct_after" -gt 0 ] && pass "conntrack entry survived" || fail "conntrack entry was lost ($ct_before -> $ct_after)"

loss=$(awk -F', ' '/packet loss/ {print $3}' /tmp/fwt-ping.$$ | cut -d% -f1)
rm -f /tmp/fwt-ping.$$
echo "packet loss during reloads: ${loss:-unknown}%"
[ "${loss:-100}" = "0" ] && pass "no packets lost during reloads" || fail "${loss:-all}% of packets lost during reloads"

results

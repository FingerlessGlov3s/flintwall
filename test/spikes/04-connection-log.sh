#!/bin/sh
# Can one record per connection hold the zones, the rule that allowed it, the NAT rule and
# both address pairs, by joining log messages and conntrack events on the connection id?
#
#   client --lan0-- fw --wan0-- net      outbound, with source NAT
#   dmz    --dmz0-- fw                   inbound port forward, with destination NAT
#
# Needs the connlog binary beside this script. See README.md.
. "$(dirname "$0")/lib.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=/tmp/fwt-connlog.$$
PUB=203.0.113.1

modprobe nfnetlink_log nf_conntrack_netlink 2>/dev/null
for ns in fwt-fw fwt-client fwt-net fwt-dmz; do newns "$ns"; done
in_fw sysctl -qw net.ipv4.ip_forward=1 net.netfilter.nf_conntrack_acct=1
link fwt-fw lan0 10.1.0.1/24 fwt-client c0 10.1.0.2/24
link fwt-fw wan0 $PUB/24 fwt-net n0 203.0.113.2/24
link fwt-fw dmz0 10.6.0.1/24 fwt-dmz d0 10.6.0.2/24
ip -n fwt-client route add default via 10.1.0.1
ip -n fwt-dmz route add default via 10.6.0.1

# Each accept and each NAT rule logs only the first packet of a connection
load_rules <<EOF
flush ruleset
table inet t {
	chain nat_pre { type nat hook prerouting priority dstnat;
		iifname "wan0" tcp dport 8443 log group 5 prefix "nat=dnat-web" dnat ip to 10.6.0.2:443
		iifname "lan0" ip daddr $PUB tcp dport 8443 log group 5 prefix "dnat=hairpin-web" dnat ip to 10.6.0.2:443
	}
	chain forward { type filter hook forward priority 0; policy drop;
		iifname "lan0" oifname "wan0" jump p_TRUST_INTERNET
		iifname "lan0" oifname "dmz0" ct state new log group 5 prefix "zones=TRUST>DMZ rule=lan-to-web" accept
		iifname "lan0" oifname "dmz0" ct state established,related accept
		iifname "dmz0" oifname "lan0" ct state established,related accept
		iifname "wan0" oifname "lan0" ct state established,related accept
		iifname "wan0" oifname "dmz0" jump p_INTERNET_DMZ
		iifname "dmz0" oifname "wan0" ct state established,related accept
	}
	chain p_TRUST_INTERNET {
		ct state established,related accept
		tcp dport 9999 log group 5 prefix "zones=TRUST>INTERNET rule=deny-9999" drop
		ct state new log group 5 prefix "zones=TRUST>INTERNET rule=allow-out" accept
	}
	chain p_INTERNET_DMZ {
		ct state established,related accept
		ct state new tcp dport 443 log group 5 prefix "zones=INTERNET>DMZ rule=allow-web" accept
	}
	chain nat_post { type nat hook postrouting priority srcnat;
		oifname "wan0" ip saddr 10.1.0.0/24 log group 5 prefix "nat=out-snat" snat ip to $PUB
		oifname "dmz0" ip saddr 10.1.0.0/24 log group 5 prefix "snat=hairpin-src" masquerade
	}
}
EOF

# Servers answer with some data, so byte counters have something to show
ip netns exec fwt-net sh -c 'while :; do echo hello | nc -l -p 8080 >/dev/null 2>&1; done' &
ip netns exec fwt-dmz sh -c 'while :; do echo hello | nc -l -p 443 >/dev/null 2>&1; done' &

in_fw "$HERE/connlog" -group 5 -for 9s >"$OUT" 2>/dev/null &
LOGGER=$!
sleep 1.5

ip netns exec fwt-client sh -c 'echo ping | nc -w 2 203.0.113.2 8080 >/dev/null 2>&1'
ip netns exec fwt-net sh -c "echo ping | nc -w 2 $PUB 8443 >/dev/null 2>&1"
ip netns exec fwt-client sh -c 'echo ping | nc -w 2 203.0.113.2 9999 >/dev/null 2>&1'
# Hairpin: a LAN client uses the public address of a port-forwarded server, so both ends change
ip netns exec fwt-client sh -c "echo ping | nc -w 2 $PUB 8443 >/dev/null 2>&1"
sleep 1
# Ends connections now, rather than waiting out TIME_WAIT, so end records can be checked
in_fw conntrack -F >/dev/null 2>&1
wait "$LOGGER"

echo "--- records ---"; cat "$OUT"; echo "---------------"

has() { grep "$1" "$OUT" | grep -q "$2"; }

# Outbound: rule, NAT rule, the private source, and the translated source all in one record
if has 'rule=allow-out' 'nat=out-snat' && has 'rule=allow-out' '"src":"10.1.0.2:' && has 'rule=allow-out' "\"nat_src\":\"$PUB:"; then
	pass "outbound record has the rule, NAT rule, original source and translated source"
else fail "outbound record is incomplete"; fi
has 'rule=allow-out' '"dst":"203.0.113.2:8080"' && pass "outbound record has the destination" || fail "outbound destination missing"

# Inbound: original destination is the public address, translated is the server
if has 'rule=allow-web' 'nat=dnat-web' && has 'rule=allow-web' "\"dst\":\"$PUB:8443\"" && has 'rule=allow-web' '"nat_dst":"10.6.0.2:443"'; then
	pass "inbound record has the rule, NAT rule, public destination and real destination"
else fail "inbound record is incomplete"; fi

# Interfaces it arrived on and left by, not only its zones
has 'rule=allow-out' '"in_interface":"lan0"' && has 'rule=allow-out' '"out_interface":"wan0"' && pass "outbound record has both interfaces" || fail "outbound interfaces are wrong"
has 'rule=allow-web' '"in_interface":"wan0"' && has 'rule=allow-web' '"out_interface":"dmz0"' && pass "inbound record has both interfaces" || fail "inbound interfaces are wrong"
has 'rule=deny-9999' '"in_interface":"lan0"' && has 'rule=deny-9999' '"out_interface":"wan0"' && pass "a denied connection has both interfaces" || fail "denied interfaces are wrong"

# Source and destination NAT together
if has 'rule=lan-to-web' 'dnat=hairpin-web' && has 'rule=lan-to-web' 'snat=hairpin-src' 	&& has 'rule=lan-to-web' '"src":"10.1.0.2:' && has 'rule=lan-to-web' "\"dst\":\"$PUB:8443\"" 	&& has 'rule=lan-to-web' '"nat_src":"10.6.0.1:' && has 'rule=lan-to-web' '"nat_dst":"10.6.0.2:443"' 	&& has 'rule=lan-to-web' '"in_interface":"lan0"' && has 'rule=lan-to-web' '"out_interface":"dmz0"'; then
	pass "both NAT rules and all four addresses are in one record, and its zone is the real egress"
else fail "the record with both kinds of NAT is incomplete"; fi

# Zones come through in the same record
has 'rule=allow-out' 'zones=TRUST>INTERNET' && pass "zones are in the record" || fail "zones missing"

# A denied connection is recorded too, and never becomes a tracked connection
if has 'rule=deny-9999' '"conntrack_new":false'; then pass "denied connection is logged, and not tracked"
else fail "denied connection wasn't handled as expected"; fi

# Byte counts at the end
if grep 'rule=allow-out' "$OUT" | grep -q '"ended":true' && ! grep 'rule=allow-out' "$OUT" | grep -q '"reply_bytes":0'; then
	pass "end of connection reports bytes"
else fail "no end record or no byte counts"; fi

grep -q 'log_without_conntrack' "$OUT" && echo "NOTE: some log messages had no connection attached: $(grep -c log_without_conntrack "$OUT")"
rm -f "$OUT"
results

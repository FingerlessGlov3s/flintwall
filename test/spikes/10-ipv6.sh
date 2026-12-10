#!/bin/sh
# The firewall designs again, on IPv6, where different code runs: pinning, stateless pairs, the
# connection log with NAT66, and MSS clamping. Needs the connlog binary beside this script.
#
#   client --lan0-- fw --vpn0-- vpn      zone VPN
#                      --wan0-- net      zone INTERNET
#                      --wan1-- net      zone INTERNET
#                      --pub0-- pub      zone PUBLIC, stateless
#                      --dmz0-- dmz      zone DMZ, port forwarded
# Run as root. See README.md.
. "$(dirname "$0")/lib.sh"
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=/tmp/fwt-v6.$$

DST=2001:db8:ffff::10   # Reachable through both the VPN and the internet
EXC=2001:db8:ffff::99   # A host exception in TRUST -> INTERNET
PUB=2001:db8:50::1      # The router's public address
PHOST=2001:db8:60::50   # A public host, on a stateless pair

newns6() {
	newns "$1"
	ip netns exec "$1" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0 net.ipv6.conf.all.forwarding=0
}
topology() {
	cleanup
	for ns in fwt-fw fwt-client fwt-vpn fwt-net fwt-pub fwt-dmz; do newns6 "$ns"; done
	in_fw sysctl -qw net.ipv6.conf.all.forwarding=1 net.netfilter.nf_conntrack_acct=1
	link fwt-fw lan0 2001:db8:1::1/64 fwt-client c0 2001:db8:1::2/64
	link fwt-fw vpn0 2001:db8:3::1/64 fwt-vpn v0 2001:db8:3::2/64
	link fwt-fw wan0 $PUB/64 fwt-net n0 2001:db8:50::2/64
	link fwt-fw wan1 2001:db8:4::1/64 fwt-net n1 2001:db8:4::2/64
	link fwt-fw pub0 2001:db8:5::1/64 fwt-pub p0 $PHOST/128
	link fwt-fw dmz0 2001:db8:6::1/64 fwt-dmz d0 2001:db8:6::2/64
	ip -6 -n fwt-client route add default via 2001:db8:1::1
	ip -6 -n fwt-dmz route add default via 2001:db8:6::1
	for a in "$DST" "$EXC"; do
		ip -6 -n fwt-vpn addr add "$a/128" dev lo nodad
		ip -6 -n fwt-net addr add "$a/128" dev lo nodad
	done
	ip -6 -n fwt-vpn route add 2001:db8:1::/64 via 2001:db8:3::1
	ip -6 -n fwt-net route add 2001:db8:1::/64 via 2001:db8:50::1
	ip -6 -n fwt-net route add $PHOST/128 via 2001:db8:50::1
	# A public host on a VLAN with no shared subnet, using the router's link-local address
	ll=$(ip -6 -n fwt-fw -o addr show dev pub0 scope link | awk '{print $4}' | cut -d/ -f1)
	ip -6 -n fwt-pub route add default via "$ll" dev p0
	ip -6 -n fwt-fw route add $PHOST/128 dev pub0
}
ping6() { ip netns exec "$1" ping -6 "$@"; }
ct_count() { in_fw conntrack -L -f ipv6 2>/dev/null | grep -c "$1"; }

echo "======== Established flow pin ========"
pair_rules() { # $1 is the established check for the INTERNET pairs
	load_rules <<EOF
flush ruleset
table inet t {
	counter leak { }
	chain forward { type filter hook forward priority 0; policy drop;
		iifname "lan0" oifname "vpn0" jump client_vpn
		iifname "vpn0" oifname "lan0" jump vpn_client
		iifname "lan0" oifname { "wan0", "wan1" } jump client_internet
		iifname { "wan0", "wan1" } oifname "lan0" jump internet_client
	}
	chain client_vpn { ct state established,related ct mark 0x1 accept; ct state new ct mark set 0x1 accept; }
	chain vpn_client { ct state established,related ct mark 0x1 accept; }
	chain client_internet { ct state established,related $1 accept; ip6 daddr $EXC ct state new ct mark set 0x2 accept; }
	chain internet_client { ct state established,related $1 accept; }
	chain post { type filter hook postrouting priority 0;
		oifname { "wan0", "wan1" } ip6 saddr 2001:db8:1::2 ip6 daddr $DST counter name leak
	}
}
EOF
}
moved_leak() {
	ip -6 -n fwt-fw route replace "$DST/128" via 2001:db8:3::2
	ip netns exec fwt-client ping -6 -i 0.2 -q "$DST" >/dev/null 2>&1 &
	P=$!; sleep 2
	ip -6 -n fwt-fw route replace "$DST/128" via 2001:db8:50::2
	sleep 3; kill "$P" 2>/dev/null
	packets leak
}
topology; pair_rules ""
n=$(moved_leak); echo "plain established: leaked $n"
[ "${n:-0}" -gt 0 ] && pass "the leak is real on IPv6 too, so this can detect it" || fail "no leak without the pin, so this test proves nothing"
topology; pair_rules "ct mark 0x2"
n=$(moved_leak); echo "pinned: leaked $n"
[ "${n:-1}" -eq 0 ] && pass "the pin stops the moved flow on IPv6" || fail "the pin leaked $n packets"
ip -6 -n fwt-fw route replace "$EXC/128" via 2001:db8:50::2
ip netns exec fwt-client ping -6 -i 0.2 -c 30 "$EXC" >"$OUT.p" 2>&1 &
P=$!; sleep 2
ip -6 -n fwt-fw route replace "$EXC/128" via 2001:db8:4::2
wait "$P"
loss=$(awk -F', ' '/packet loss/ {print $3}' "$OUT.p" | cut -d% -f1)
[ "$loss" = "0" ] && pass "a move within a zone keeps the flow on IPv6" || fail "$loss% lost moving within a zone"

echo "======== Stateless pair ========"
topology
load_rules <<EOF
flush ruleset
table inet t {
	counter stateless { }
	chain raw { type filter hook prerouting priority raw;
		iifname "wan0" fib daddr . mark oifname "pub0" counter name stateless notrack
		iifname "pub0" fib daddr . mark oifname "wan0" notrack
	}
	chain forward { type filter hook forward priority 0; policy drop;
		iifname "wan0" oifname "pub0" ct state untracked accept
		iifname "pub0" oifname "wan0" ct state untracked accept
		iifname "wan0" oifname "dmz0" accept
		iifname "dmz0" oifname "wan0" ct state established,related accept
	}
}
EOF
ip -6 -n fwt-net route add 2001:db8:6::/64 via $PUB 2>/dev/null
in_fw conntrack -F 2>/dev/null
ip netns exec fwt-net ping -6 -c 4 -i 0.2 -W 2 -q $PHOST >/dev/null 2>&1 && pass "stateless path works, to a host with no shared subnet and a link-local gateway" || fail "stateless path doesn't work"
ip netns exec fwt-net ping -6 -c 4 -i 0.2 -W 2 -q 2001:db8:6::2 >/dev/null 2>&1 && pass "stateful path works" || fail "stateful path doesn't work"
a=$(ct_count "$PHOST"); b=$(ct_count "2001:db8:6::2")
echo "conntrack entries: stateless=$a stateful=$b"
[ "$b" -gt 0 ] && pass "conntrack records the stateful flow, so a zero means something" || fail "no stateful entry"
[ "$a" -eq 0 ] && pass "no entries for the stateless pair" || fail "$a entries for the stateless pair"

echo "======== Neighbour discovery on a stateless host ========"
in_fw ip -6 neigh show dev pub0 | grep -q "$PHOST" && pass "neighbour discovery works for the public host" || fail "no neighbour entry"

echo "======== Connection log with NAT66 ========"
topology
modprobe -a nfnetlink_log nf_conntrack_netlink 2>/dev/null
load_rules <<EOF
flush ruleset
table inet t {
	chain nat_pre { type nat hook prerouting priority dstnat;
		iifname "wan0" tcp dport 8443 log group 5 prefix "dnat=web" dnat ip6 to [2001:db8:6::2]:443
		iifname "lan0" ip6 daddr $PUB tcp dport 8443 log group 5 prefix "dnat=hairpin" dnat ip6 to [2001:db8:6::2]:443
		iifname "wan0" tcp dport 8444 dnat ip6 to [2001:db8:6::2]:444
	}
	chain forward { type filter hook forward priority 0; policy drop;
		ct state established,related accept
		iifname "wan0" oifname "dmz0" tcp dport 444 log group 5 prefix "zones=INTERNET>DMZ rule=deny-dmz" drop
		iifname "lan0" oifname "pub0" log group 5 prefix "zones=TRUST>PUBLIC rule=nonat" accept
		iifname "lan0" oifname "wan0" tcp dport 9999 log group 5 prefix "zones=TRUST>INTERNET rule=deny-9999" drop
		iifname "lan0" oifname "wan0" log group 5 prefix "zones=TRUST>INTERNET rule=out" accept
		iifname "wan0" oifname "dmz0" tcp dport 443 log group 5 prefix "zones=INTERNET>DMZ rule=web" accept
		iifname "lan0" oifname "dmz0" log group 5 prefix "zones=TRUST>DMZ rule=hair" accept
	}
	chain nat_post { type nat hook postrouting priority srcnat;
		oifname "wan0" ip6 saddr 2001:db8:1::/64 log group 5 prefix "snat=out" masquerade
		oifname "dmz0" ip6 saddr 2001:db8:1::/64 log group 5 prefix "snat=hair" masquerade
	}
}
EOF
ip netns exec fwt-net sh -c 'while :; do echo hello | nc -l -p 8080 >/dev/null 2>&1; done' &
ip netns exec fwt-dmz sh -c 'while :; do echo hello | nc -l -p 443 >/dev/null 2>&1; done' &
sleep 0.3
ip netns exec fwt-pub sh -c 'while :; do echo hello | nc -l -p 8090 >/dev/null 2>&1; done' &
sleep 0.3
in_fw "$HERE/connlog" -group 5 -for 14s >"$OUT" 2>/dev/null &
L=$!; sleep 1.5
ip netns exec fwt-client sh -c 'echo x | nc -w 2 2001:db8:50::2 8080 >/dev/null 2>&1'
ip netns exec fwt-net sh -c "echo x | nc -w 2 $PUB 8443 >/dev/null 2>&1"
ip netns exec fwt-client sh -c "echo x | nc -w 2 $PUB 8443 >/dev/null 2>&1"
ip netns exec fwt-client sh -c 'echo x | nc -w 2 2001:db8:50::2 9999 >/dev/null 2>&1'
ip netns exec fwt-net sh -c "echo x | nc -w 2 $PUB 8444 >/dev/null 2>&1"
ip netns exec fwt-client sh -c "echo x | nc -w 2 $PHOST 8090 >/dev/null 2>&1"
ip netns exec fwt-client ping -6 -c 2 -i 0.2 -W 1 -q $PHOST >/dev/null 2>&1
wait "$L"
echo "--- records"; sed -E 's/,"conntrack_new":[a-z]*,"ended":[a-z]*,"orig_bytes":[0-9]*,"reply_bytes":[0-9]*,"log_before_new":[a-z]*//' "$OUT" | cut -c1-280; echo "---"
has() { grep "$1" "$OUT" | grep -q "$2"; }
has 'rule=out' '"src":"\[2001:db8:1::2\]:' && pass "IPv6 source has brackets around the address" || fail "IPv6 source is badly formatted"
has 'rule=out' "\"nat_src\":\"\\[$PUB\\]:" && has 'rule=out' 'snat=out' && pass "NAT66 source NAT recorded, with its rule" || fail "source NAT66 record wrong"
has 'rule=web' "\"dst\":\"\\[$PUB\\]:8443\"" && has 'rule=web' '"nat_dst":"\[2001:db8:6::2\]:443"' && pass "NAT66 port forward recorded" || fail "port forward record wrong"
has 'rule=hair' 'dnat=hairpin' && has 'rule=hair' 'snat=hair' && has 'rule=hair' '"out_interface":"dmz0"' && pass "both kinds of NAT together on IPv6" || fail "hairpin record wrong"
has 'rule=out' '"in_interface":"lan0"' && has 'rule=out' '"out_interface":"wan0"' && pass "interfaces recorded" || fail "interfaces wrong"
if has 'rule=deny-9999' '"conntrack_new":false' && has 'rule=deny-9999' '"src":"\[2001:db8:1::2\]:' && has 'rule=deny-9999' '"dst":"\[2001:db8:50::2\]:9999"'; then
	pass "a denied IPv6 connection is logged, with its addresses"
else fail "denied record is missing its addresses"; fi
[ "$(grep -c 'rule=deny-9999' "$OUT")" = 1 ] && has 'rule=deny-9999' '"count":[1-9]' && pass "retransmits of one denied connection make one record, with a count: $(grep 'rule=deny-9999' "$OUT" | grep -o '"count":[0-9]*')" || fail "a denied connection made $(grep -c 'rule=deny-9999' "$OUT") records"
has 'rule=deny-dmz' "\"dst\":\"\\[$PUB\\]:8444\"" && has 'rule=deny-dmz' '"nat_dst":"\[2001:db8:6::2\]:444"' && pass "a denied port forward shows the public address the client used, and the real target" || fail "denied port forward lost an address"
tcp() { grep 'rule=nonat' "$OUT" | grep '"proto":6,'; }
icmp() { grep 'rule=nonat' "$OUT" | grep '"proto":58,'; }
tcp | grep -q '"nat":"none"' && ! tcp | grep -q '"nat_src"' && ! tcp | grep -q '"nat_dst"' && pass "with no NAT, the normal case on IPv6, the record says none and repeats nothing" || fail "no-NAT record is wrong"
tcp | grep -q "\"dst\":\"\\[$PHOST\\]:8090\"" && pass "no-NAT record has its destination" || fail "no-NAT destination wrong"
icmp | grep -q "\"dst\":\"$PHOST\"" && icmp | grep -q '"src":"2001:db8:1::2"' && pass "an ICMPv6 record has plain addresses, with no ports" || fail "ICMPv6 addresses wrong: $(icmp | cut -c1-200)"

echo "======== NPTv6: the host part stays the same ========"
topology
ip -6 -n fwt-client addr add 2001:db8:1::3/64 dev c0 nodad
ip -6 -n fwt-net route add 2001:db8:70::/64 via $PUB
load_rules <<'EOF'
flush ruleset
table inet t {
	chain post { type nat hook postrouting priority srcnat;
		oifname "wan0" snat ip6 prefix to ip6 saddr map { 2001:db8:1::/64 : 2001:db8:70::/64 }
	}
}
EOF
ip netns exec fwt-net tcpdump --immediate-mode -nn -U -i n0 -w "$OUT.n" icmp6 >/dev/null 2>&1 &
TD=$!; sleep 0.7
ip netns exec fwt-client ping -6 -c 1 -W 1 -q -I 2001:db8:1::2 2001:db8:50::2 >/dev/null 2>&1 && r2=ok
ip netns exec fwt-client ping -6 -c 1 -W 1 -q -I 2001:db8:1::3 2001:db8:50::2 >/dev/null 2>&1 && r3=ok
sleep 0.5; kill "$TD" 2>/dev/null; wait "$TD" 2>/dev/null
seen=$(tcpdump -nn -r "$OUT.n" 2>/dev/null | grep 'echo request' | awk '{print $3}' | sort -u | tr '\n' ' ')
echo "sources at the far end: $seen"
[ "$r2$r3" = okok ] && pass "both hosts get answers through it" || fail "no answers through NPTv6"
case "$seen" in *2001:db8:70::2*2001:db8:70::3*) pass "each host keeps its host part in the new prefix" ;; *) fail "host parts weren't kept" ;; esac

echo "======== Packet Too Big gets through a stateful pair, with NAT ========"
ptb_rules() {
	load_rules <<EOF
flush ruleset
table inet t {
	chain forward { type filter hook forward priority 0; policy drop;
		iifname "lan0" oifname "wan0" accept
		iifname "wan0" oifname "lan0" ct state $1 accept
	}
	chain post { type nat hook postrouting priority srcnat; oifname "wan0" masquerade; }
}
EOF
}
FAR=2001:db8:7::2
ptb_topology() {
	topology
	newns6 fwt-far
	ip netns exec fwt-net sysctl -qw net.ipv6.conf.all.forwarding=1
	link fwt-net n2 2001:db8:7::1/64 fwt-far f0 $FAR/64
	ip -n fwt-net link set n2 mtu 1300
	ip -n fwt-far link set f0 mtu 1300
	ip -6 -n fwt-far route add default via 2001:db8:7::1
	ip -6 -n fwt-fw route add 2001:db8:7::/64 via 2001:db8:50::2
}
big_ping() { ip netns exec fwt-client ping -6 -M do -s 1400 -c 3 -i 0.3 -W 1 "$FAR" 2>&1; }
small_ping() { ip netns exec fwt-client ping -6 -s 1200 -c 2 -i 0.2 -W 1 -q "$FAR" >/dev/null 2>&1; }
ptb_topology; ptb_rules "established"
small_ping && pass "small packets work in the control" || fail "control path doesn't work"
big_ping | grep -q 'mtu=1300' && fail "control: Packet Too Big arrived without allowing related traffic, so this proves nothing" || pass "control: without related, Packet Too Big is dropped, so path MTU discovery would silently fail"
ptb_topology; ptb_rules "established,related"
small_ping && pass "small packets work" || fail "path doesn't work"
big_ping | grep -q 'mtu=1300' && pass "the client learns the smaller path MTU, through NAT" || fail "Packet Too Big didn't reach the client"

echo "======== IPv6 aliases: a host, its neighbour, a network, and the other family ========"
topology
for n in 2001:db8:ffff::/48 2001:db8:fffe::/48 2001:db8:fffd::/48; do ip -6 -n fwt-fw route add "$n" via 2001:db8:50::2; done
for a in 2001:db8:fffe::1 2001:db8:fffe::2 2001:db8:ffff:1::5 2001:db8:fffd::1; do ip -6 -n fwt-net addr add "$a/128" dev lo nodad; done
alias_rules() {
	load_rules <<EOF
flush ruleset
table inet t {
	set l_v4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }
	set l_v6 { type ipv6_addr; flags interval; auto-merge; elements = { 2001:db8:fffe::1/128, 2001:db8:ffff::/48 } }
	chain forward { type filter hook forward priority 0; policy drop;
		ct state established,related accept
		$1
	}
}
EOF
}
reach() { ip netns exec fwt-client ping -6 -c 1 -W 1 -q "$1" >/dev/null 2>&1; }
alias_rules 'iifname "lan0" accept'
reach 2001:db8:fffe::2 && reach 2001:db8:fffd::1 && pass "controls: every host answers when nothing is filtered" || fail "a control host doesn't answer"
alias_rules 'iifname "lan0" ip6 daddr @l_v6 accept'
reach 2001:db8:fffe::1 && pass "a /128 member is allowed" || fail "/128 member blocked"
reach 2001:db8:fffe::2 && fail "the next address along got through a /128" || pass "its neighbour is blocked"
reach 2001:db8:ffff:1::5 && pass "an address inside a /48 member is allowed" || fail "/48 member blocked"
reach 2001:db8:fffd::1 && fail "an address outside the alias got through" || pass "an address outside the alias is blocked"
alias_rules 'iifname "lan0" ip daddr @l_v4 accept'
reach 2001:db8:fffe::1 && fail "an IPv4 rule let IPv6 through" || pass "a rule on IPv4 members doesn't match IPv6"
rm -f "$OUT" "$OUT".*
results

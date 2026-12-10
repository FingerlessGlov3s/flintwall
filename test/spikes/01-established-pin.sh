#!/bin/sh
# Does an established flow leak out of the WAN when its route moves from the VPN, in a pair
# that has a rule? Does pinning the flow to its zone pair stop that, while failover between
# two interfaces in the same zone keeps flows alive?
#
#   client --lan0-- fw --vpn0-- vpn         zone VPN
#                      --wan0-- net         zone INTERNET
#                      --wan1-- net         zone INTERNET
#
# Run as root. See README.md.
. "$(dirname "$0")/lib.sh"

DST=203.0.113.10    # Reachable through both the VPN and the internet
EXC=203.0.113.99    # The single host exception in CLIENT -> INTERNET

topology() {
	cleanup
	for ns in fwt-fw fwt-client fwt-vpn fwt-net; do newns "$ns"; done
	in_fw sysctl -qw net.ipv4.ip_forward=1
	link fwt-fw lan0 10.1.0.1/24 fwt-client c0 10.1.0.2/24
	link fwt-fw vpn0 10.3.0.1/24 fwt-vpn v0 10.3.0.2/24
	link fwt-fw wan0 10.2.0.1/24 fwt-net n0 10.2.0.2/24
	link fwt-fw wan1 10.4.0.1/24 fwt-net n1 10.4.0.2/24
	ip -n fwt-client route add default via 10.1.0.1
	for a in "$DST" "$EXC"; do
		ip -n fwt-vpn addr add "$a/32" dev lo
		ip -n fwt-net addr add "$a/32" dev lo
	done
	ip -n fwt-vpn route add 10.1.0.0/24 via 10.3.0.1
	# Replies always return by wan0, so a same-zone move is asymmetric, as real failover can be
	ip -n fwt-net route add 10.1.0.0/24 via 10.2.0.1
}

# $1 is the established match for one pair, built by the caller
ruleset() {
	load_rules <<EOF
flush ruleset
table inet t {
	counter leak { }
	counter new_exc { }
	chain forward {
		type filter hook forward priority 0; policy drop;
		iifname "lan0" oifname "vpn0" jump client_vpn
		iifname "vpn0" oifname "lan0" jump vpn_client
		iifname "lan0" oifname { "wan0", "wan1" } jump client_internet
		iifname { "wan0", "wan1" } oifname "lan0" jump internet_client
	}
	chain client_vpn {
		ct state established,related $1 0x1 accept
		ct state new ct mark set 0x1 accept
	}
	chain vpn_client { ct state established,related $1 0x1 accept; }
	chain client_internet {
		ct state established,related $2 0x2 accept
		ip daddr $EXC ct state new ct mark set 0x2 counter name new_exc accept
	}
	chain internet_client { ct state established,related $2 0x2 accept; }
	chain post {
		type filter hook postrouting priority 0;
		oifname { "wan0", "wan1" } ip saddr 10.1.0.2 ip daddr $DST counter name leak
	}
}
EOF
}

# Starts a client flow through the VPN, moves its route to the WAN, and prints leaked packets
moved_flow_leak() {
	ip -n fwt-fw route replace "$DST/32" via 10.3.0.2
	ip netns exec fwt-client ping -i 0.2 -q "$DST" >/dev/null 2>&1 &
	P=$!
	sleep 2
	ip -n fwt-fw route replace "$DST/32" via 10.2.0.2
	sleep 3
	kill "$P" 2>/dev/null
	packets leak
}

echo "== A: plain established accept in each pair =="
topology
load_rules <<EOF
flush ruleset
table inet t {
	counter leak { }
	chain forward {
		type filter hook forward priority 0; policy drop;
		iifname "lan0" oifname "vpn0" jump client_vpn
		iifname "vpn0" oifname "lan0" jump vpn_client
		iifname "lan0" oifname { "wan0", "wan1" } jump client_internet
		iifname { "wan0", "wan1" } oifname "lan0" jump internet_client
	}
	chain client_vpn { ct state established,related accept; ct state new accept; }
	chain vpn_client { ct state established,related accept; }
	chain client_internet { ct state established,related accept; ip daddr $EXC accept; }
	chain internet_client { ct state established,related accept; }
	chain post {
		type filter hook postrouting priority 0;
		oifname { "wan0", "wan1" } ip saddr 10.1.0.2 ip daddr $DST counter name leak
	}
}
EOF
n=$(moved_flow_leak)
echo "leaked packets: $n"
# This is the positive control: without the pin, the leak must happen
if [ "${n:-0}" -gt 0 ]; then
	pass "the leak is real without the pin, so this test can detect it"
else
	fail "no leak without the pin: the design's assumption is wrong, or this test can't see it"
fi

echo "== B: established accept pinned to the zone pair =="
topology
ruleset "ct mark" "ct mark"
n=$(moved_flow_leak)
echo "leaked packets: $n"
if [ "${n:-1}" -eq 0 ]; then pass "the pin stops the moved flow"; else fail "the pin leaked $n packets"; fi

echo "== C: failover within a zone keeps the flow =="
topology
ruleset "ct mark" "ct mark"
ip -n fwt-fw route replace "$EXC/32" via 10.2.0.2
ip netns exec fwt-client ping -i 0.2 -c 40 "$EXC" >/tmp/fwt-ping.$$ 2>&1 &
P=$!
sleep 2
ip -n fwt-fw route replace "$EXC/32" via 10.4.0.2
wait "$P"
loss=$(awk -F', ' '/packet loss/ {print $3}' /tmp/fwt-ping.$$ | cut -d% -f1)
rm -f /tmp/fwt-ping.$$
echo "packet loss: ${loss:-unknown}%"
if [ "${loss:-100}" = "0" ]; then pass "flow survives a move inside the zone"; else fail "flow lost ${loss:-all}% moving inside the zone"; fi

echo "== D: the exception still works for a new flow =="
n=$(packets new_exc)
if [ "${n:-0}" -gt 0 ]; then pass "the exception rule matched"; else fail "the exception rule never matched, so C proves nothing"; fi

results

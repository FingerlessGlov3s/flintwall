#!/bin/sh
# Does a raw-priority fib lookup skip conntrack for exactly the stateless pair, and leave other
# traffic from the same interface tracked?
#
#   net --wan0-- fw --pub0-- public        INTERNET <-> PUBLIC, stateless
#                   --dmz0-- dmz           INTERNET <-> DMZ, stateful
#
# Run as root. See README.md.
. "$(dirname "$0")/lib.sh"

for ns in fwt-fw fwt-net fwt-pub fwt-dmz; do newns "$ns"; done
in_fw sysctl -qw net.ipv4.ip_forward=1
link fwt-fw wan0 10.2.0.1/24 fwt-net n0 10.2.0.2/24
link fwt-fw pub0 10.5.0.1/24 fwt-pub p0 203.0.113.50/24
link fwt-fw dmz0 10.6.0.1/24 fwt-dmz d0 10.6.0.2/24
ip -n fwt-fw route add 203.0.113.50/32 dev pub0
ip -n fwt-net route add default via 10.2.0.1
ip -n fwt-pub route add default via 10.5.0.1 dev p0 onlink
ip -n fwt-dmz route add default via 10.6.0.1

# Check the expression alone first, so a syntax failure is a clear answer
if in_fw nft -c -f - <<'EOF'
table inet t {
	chain raw { type filter hook prerouting priority raw;
		iifname "wan0" fib daddr . mark oifname "pub0" notrack
	}
}
EOF
then pass "nft accepts fib daddr . mark oifname at raw priority"
else fail "nft refuses the expression"; results; fi

load_rules <<'EOF'
flush ruleset
table inet t {
	counter stateless { }
	counter untracked_seen { }
	chain raw { type filter hook prerouting priority raw;
		iifname "wan0" fib daddr . mark oifname "pub0" counter name stateless notrack
		iifname "pub0" fib daddr . mark oifname "wan0" notrack
	}
	chain forward { type filter hook forward priority 0; policy drop;
		iifname "wan0" oifname "pub0" ct state untracked counter name untracked_seen accept
		iifname "pub0" oifname "wan0" ct state untracked accept
		iifname "wan0" oifname "dmz0" accept
		iifname "dmz0" oifname "wan0" ct state established,related accept
	}
}
EOF

in_fw conntrack -F 2>/dev/null
ip netns exec fwt-net ping -c 5 -i 0.2 -q 203.0.113.50 >/dev/null 2>&1; pub_rc=$?
ip netns exec fwt-net ping -c 5 -i 0.2 -q 10.6.0.2 >/dev/null 2>&1; dmz_rc=$?

# Positive controls: both paths work, and conntrack sees the stateful one
if [ "$pub_rc" -eq 0 ]; then pass "stateless path carries traffic both ways"; else fail "stateless path doesn't work"; fi
if [ "$dmz_rc" -eq 0 ]; then pass "stateful path carries traffic"; else fail "stateful path doesn't work"; fi

pub_ct=$(in_fw conntrack -L 2>/dev/null | grep -c '203\.0\.113\.50')
dmz_ct=$(in_fw conntrack -L 2>/dev/null | grep -c '10\.6\.0\.2')
echo "conntrack entries: stateless=$pub_ct stateful=$dmz_ct"
if [ "$dmz_ct" -gt 0 ]; then pass "conntrack records the stateful flow, so this check can see entries"; else fail "no stateful entry, so a zero below would prove nothing"; fi
if [ "$pub_ct" -eq 0 ]; then pass "no conntrack entries for the stateless pair"; else fail "$pub_ct entries for the stateless pair"; fi

n=$(packets stateless); u=$(packets untracked_seen)
echo "classifier packets: $n, forward untracked accepts: $u"
if [ "${n:-0}" -gt 0 ] && [ "${u:-0}" -gt 0 ]; then pass "classifier and untracked accept both ran"; else fail "classifier or untracked accept didn't run"; fi

results

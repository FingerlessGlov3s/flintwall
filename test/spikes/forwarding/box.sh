#!/bin/sh
# Sets up the device under test for one scenario. Run as root on the box, with the test port as $PORT.
#   box.sh <scenario>
# Only touches the test port's VLANs. The management interface isn't part of any forwarding.
set -u
PORT=${PORT:-eth5}
S=$1

reset() {
	nft flush ruleset 2>/dev/null
	killall -q pppd 2>/dev/null
	sleep 0.5
	for d in "$PORT.10" "$PORT.20" "$PORT.30" ifb-wan; do ip link del "$d" 2>/dev/null; done
	ip route flush table 100 2>/dev/null
}

base() {
	modprobe -a 8021q nf_tables nft_ct nft_masq nf_flow_table nft_flow_offload sch_cake ifb act_mirred cls_matchall sch_ingress pppoe pppox ppp_generic ppp_async 2>/dev/null
	ip link set "$PORT" mtu 1508 up
	ip link add link "$PORT" name "$PORT.10" type vlan id 10
	ip link add link "$PORT" name "$PORT.20" type vlan id 20
	ip link add link "$PORT" name "$PORT.30" type vlan id 30
	ip link set "$PORT.10" mtu 1500 up
	ip link set "$PORT.20" mtu 1500 up
	ip link set "$PORT.30" mtu 1508 up
	ip addr add 10.91.10.1/24 dev "$PORT.10"
	ip addr add 10.91.20.1/24 dev "$PORT.20"
	sysctl -qw net.ipv4.ip_forward=1
	# Replies to test ranges stay on the test port, whatever else the box's routes say
	ip route replace 203.0.113.0/24 via 10.91.20.2 dev "$PORT.20"
}

# A ruleset shaped like Flintwall's: zones by verdict map, per-pair chains, established pin.
# $1 extra rules for the TRUST to INTERNET pair, $2 extra lines at table level, $3 egress interface
rules() {
	EGRESS=${3:-$PORT.20}
	nft -f - <<EOF
flush ruleset
table inet t {
	$2
	map dispatch_in { type ifname : verdict; elements = { "$PORT.10" : jump from_TRUST, "$EGRESS" : jump from_INTERNET } }
	chain mss { type filter hook forward priority mangle;
		tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu
	}
	chain forward { type filter hook forward priority 0; policy drop;
		iifname vmap @dispatch_in
	}
	chain from_TRUST {
		oifname vmap { "$EGRESS" : jump p_TRUST_INTERNET }
	}
	chain from_INTERNET {
		oifname vmap { "$PORT.10" : jump p_INTERNET_TRUST }
	}
	chain p_TRUST_INTERNET {
		ct state established,related ct mark & 0x00ffffff == 0x1 accept
		ct state invalid drop
		$1
		ct state new ct mark set 0x1 accept
	}
	chain p_INTERNET_TRUST {
		ct state established,related ct mark & 0x00ffffff == 0x1 accept
		drop
	}
	chain post { type nat hook postrouting priority srcnat;
		${NAT:-}
	}
}
EOF
}

reset
base

case "$S" in
route) ;;
firewall) rules "" "" ;;
firewall-nat) NAT="oifname \"$PORT.20\" masquerade" rules "" "" ;;
firewall-nat-offload)
	NAT="oifname \"$PORT.20\" masquerade" rules "" "flowtable ft { hook ingress priority 0; devices = { \"$PORT.10\", \"$PORT.20\" }; }"
	nft add rule inet t mss meta l4proto tcp ct state established flow add @ft
	;;
firewall-nat-alias)
	NAT="oifname \"$PORT.20\" masquerade" rules "ip daddr @big drop" "set big { type ipv4_addr; flags interval; }"
	{ echo "add element inet t big {"; awk 'BEGIN { a=11;b=0;c=0; for(i=0;i<400000;i++){ printf "%d.%d.%d.0/24,\n",a,b,c; c+=2; if(c>254){c=0;b++;if(b>255){b=0;a++}} } }'; echo "}"; } >/tmp/fwt-big.nft
	nft -f /tmp/fwt-big.nft; rm -f /tmp/fwt-big.nft
	;;
ppp|ppp-nat|ppp-nat-cake)
	pppd plugin pppoe.so "nic-$PORT.30" user spike password spike noauth nodefaultroute mtu 1500 mru 1500 \
		lcp-echo-interval 5 lcp-echo-failure 3 persist maxfail 0 holdoff 1 >/dev/null 2>&1
	for i in $(seq 1 100); do ip -4 addr show ppp0 2>/dev/null | grep -q inet && break; sleep 0.1; done
	ip route replace 203.0.113.0/24 dev ppp0
	if [ "$S" != ppp ]; then NAT='oifname "ppp0" masquerade' rules "" "" ppp0; fi
	if [ "$S" = ppp-nat-cake ]; then
		# The reference line: 100M up, 890M down, with PPPoE overhead, in both directions
		tc qdisc replace dev ppp0 root cake bandwidth 100Mbit overhead 46 mpu 84 nat dual-srchost
		ip link add ifb-wan type ifb; ip link set ifb-wan up
		tc qdisc add dev ppp0 handle ffff: ingress
		tc filter add dev ppp0 parent ffff: matchall action mirred egress redirect dev ifb-wan
		tc qdisc replace dev ifb-wan root cake bandwidth 890Mbit overhead 46 mpu 84 nat wash dual-dsthost ingress
	fi
	;;
ppp-nat-cake-nolimit) ;;
*) echo "unknown scenario $S"; exit 1 ;;
esac
echo "ready: $S mtu-ppp=$(cat /sys/class/net/ppp0/mtu 2>/dev/null)"

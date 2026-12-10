#!/bin/sh
# The client's and the server's side of the throughput baseline. Runs as root on each, from /root/tp.
#   peer.sh client up|down
#   peer.sh server up|down
#   peer.sh server routes on|off     the server's routes back to the client's network
#   peer.sh server accepted          the address the last iperf3 test came from (NAT shows here)
#   peer.sh <role> nic-offloads on|off
# The server keeps no route back unless asked, so in the NAT cases a test only passes when the
# router really translates: an untranslated SYN-ACK has nowhere to go.
set -u
D=/root/tp
NIC=${NIC:-eth1}
C4=${C4:-192.0.2.2/24} C6=${C6:-2001:db8:a::2/64} R4IN=${R4IN:-192.0.2.1} R6IN=${R6IN:-2001:db8:a::1}
S4=${S4:-198.51.100.2/24} S6=${S6:-2001:db8:b::2/64} R4OUT=${R4OUT:-198.51.100.1} R6OUT=${R6OUT:-2001:db8:b::1}
NET4C=${NET4C:-192.0.2.0/24} NET6C=${NET6C:-2001:db8:a::/64}
# The server side; on IPv6 its /64 and the others past a tunnel (scaling round 2, part C)
NET4S=${NET4S:-198.51.100.0/24} NET6S=${NET6S:-2001:db8:b::/48}
MANY4=${MANY4:-203.0.113.0/24} MANY6=${MANY6:-2001:db8:c::/64}
# A tunnel's far end (scaling round 2, part C: wgpeer.sh, ispd.sh) leaves its own settings here: the
# routes back then go into the tunnel, NIC its interface, and with no R4OUT or R6OUT straight onto it
[ -f "$D/peer.env" ] && . "$D/peer.env"
# via <gateway> dev <nic>, or dev <nic> alone for a point-to-point link with no gateway given
via() { if [ -n "$1" ]; then echo "via $1 dev $NIC"; else echo "dev $NIC"; fi; }

down() {
	[ -f "$D/iperf3.pid" ] && kill "$(cat "$D/iperf3.pid")" 2>/dev/null
	rm -f "$D/iperf3.pid"
	nft delete table inet tp 2>/dev/null
	ip addr flush dev "$NIC"
	ip link set "$NIC" down
	ip route del local "$MANY4" dev lo 2>/dev/null
	ip -6 route del local "$MANY6" dev lo 2>/dev/null
}

routes() {
	if [ "$1" = on ]; then
		ip route replace "$NET4C" $(via "$R4OUT")
		ip -6 route replace "$NET6C" $(via "$R6OUT")
		ip route replace "$MANY4" $(via "$R4OUT")
		ip -6 route replace "$MANY6" $(via "$R6OUT")
	else
		ip route del "$NET4C" 2>/dev/null
		ip -6 route del "$NET6C" 2>/dev/null
		ip route del "$MANY4" 2>/dev/null
		ip -6 route del "$MANY6" 2>/dev/null
	fi
	echo "server routes back: $(ip route show "$NET4C" | wc -l) IPv4, $(ip -6 route show "$NET6C" | wc -l) IPv6"
}

up() {
	down
	ip link set "$NIC" up
	sysctl -qw net.ipv6.conf."$NIC".accept_ra=0
	if [ "$1" = client ]; then
		ip addr add "$C4" dev "$NIC"; ip addr add "$C6" dev "$NIC" nodad
		ip route replace "$NET4S" via "$R4IN" dev "$NIC"
		ip -6 route replace "$NET6S" via "$R6IN" dev "$NIC"
		# And the test ISP's own end of a PPP session (ispd.sh), the source it picks to reach the
		# router's session address, as a host on the internet would be reached
		ip -6 route replace 2001:db8:100::/48 via "$R6IN" dev "$NIC"
		# Many clients behind this one, for the connection flood: every address in these is local
		# here (the router routes them to this one), so each answers its own SYN-ACK with a reset.
		ip route replace local "$MANY4" dev lo
		ip -6 route replace local "$MANY6" dev lo
	else
		ip addr add "$S4" dev "$NIC"; ip addr add "$S6" dev "$NIC" nodad
		# The small-packet generator's UDP stops here, counted by the NIC, with no port
		# unreachable sent back for each packet. TCP to 5309 too: SYNs nothing answers, so the
		# router's entries for them stay unreplied (scaling round 2).
		nft -f - <<-EOF
		table inet tp {
			chain pre { type filter hook prerouting priority raw; udp dport 9 counter drop; tcp dport 5309 counter drop; }
		}
		EOF
		iperf3 -s -D --pidfile "$D/iperf3.pid" --logfile "$D/iperf3.log" --forceflush
	fi
	echo "$1 up: $(ip -br addr show "$NIC")"
}

case "${1:-}/${2:-}" in
client/up | server/up) up "$1" ;;
client/down | server/down) down; echo down ;;
server/routes) routes "$3" ;;
server/accepted) awk '/Accepted connection from/ {a=$4} END {print a}' "$D/iperf3.log" | tr -d ',' ;;
*/nic-offloads)
	ethtool -K "$NIC" gro "$3" gso "$3" tso "$3" >/dev/null 2>&1
	ethtool -k "$NIC" | grep -E '^(generic-receive|generic-segmentation|tcp-segmentation)-offload' | tr '\n' ' '; echo ;;
*) echo "usage: peer.sh client|server up|down, server routes on|off, server accepted, <role> nic-offloads on|off"; exit 2 ;;
esac

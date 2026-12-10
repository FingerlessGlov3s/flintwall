#!/bin/sh
# The server VM as a plain Linux WireGuard peer of the router (scaling round 2, part C). Runs as root
# on the server, from /root/tp, after `peer.sh server up`. The server's own addresses, 198.51.100.2
# and 2001:db8:b::2, move into the tunnel, so everything run.sh sends to them crosses it; the cable
# to the router keeps an underlay of its own:
#   router eth2 198.51.100.129/26, 2001:db8:d::1/64  <->  server eth1 198.51.100.130/26, 2001:db8:d::2/64
#   router wg0  198.51.100.1/25,   2001:db8:b::1/64  <->  server wg0  198.51.100.2/25,   2001:db8:b::2/64
#   wgpeer.sh up [mtu]           a key of its own (made here, never kept), wg0 up with no peer yet;
#                                prints "server-key=<public key>"
#   wgpeer.sh peer <router key> [underlay family]
#                                the router as its one peer, at its underlay address (4 or 6)
#   wgpeer.sh bounce             the router's peer taken off and put back: the tunnel ended from
#                                this side and a new handshake needed (not the link set down,
#                                which would take its IPv6 addresses with it)
#   wgpeer.sh show               wg's view, without keys
#   wgpeer.sh down               back to `peer.sh server up`'s shape
# peer.env tells peer.sh that the routes back go into wg0, via the router's tunnel address.
set -u
D=/root/tp
NIC=${NIC:-eth1}

down() {
	ip link del wg0 2>/dev/null
	rm -f "$D/peer.env" "$D/wg.key"
	ip addr flush dev "$NIC"
	ip addr add 198.51.100.2/24 dev "$NIC"
	ip addr add 2001:db8:b::2/64 dev "$NIC" nodad
	echo "wg down: $(ip -br addr show "$NIC")"
}

up() {
	ip link del wg0 2>/dev/null
	ip addr flush dev "$NIC"
	ip addr add 198.51.100.130/26 dev "$NIC"
	ip addr add 2001:db8:d::2/64 dev "$NIC" nodad
	umask 077
	wg genkey >"$D/wg.key"
	ip link add wg0 type wireguard
	wg set wg0 listen-port 51820 private-key "$D/wg.key"
	ip link set wg0 mtu "${1:-1420}" up
	ip addr add 198.51.100.2/25 dev wg0
	ip addr add 2001:db8:b::2/64 dev wg0 nodad
	# A second far source, for the WAN defaults' positive controls: another address, another /64
	ip addr add 198.51.100.3/25 dev wg0
	ip addr add 2001:db8:b:1::3/64 dev wg0 nodad
	printf 'NIC=wg0\nR4OUT=198.51.100.1\nR6OUT=2001:db8:b::1\n' >"$D/peer.env"
	# iperf3 and the holders bound to the addresses that moved: start them again
	[ -f "$D/iperf3.pid" ] && kill "$(cat "$D/iperf3.pid")" 2>/dev/null
	sleep 1
	iperf3 -s -D --pidfile "$D/iperf3.pid" --logfile "$D/iperf3.log" --forceflush
	echo "server-key=$(wg pubkey <"$D/wg.key")"
}

peer() {
	ep=198.51.100.129
	[ "${2:-4}" = 6 ] && ep=[2001:db8:d::1]
	wg set wg0 peer "$1" endpoint "$ep:51820" allowed-ips 0.0.0.0/0,::/0
	echo "peer set, endpoint $ep:51820"
}

case "${1:-}" in
up) up "${2:-}" ;;
peer) peer "$2" "${3:-4}" ;;
bounce)
	k=$(wg show wg0 peers | head -1); e=$(wg show wg0 endpoints | head -1 | cut -f2)
	wg set wg0 peer "$k" remove; sleep 2
	wg set wg0 peer "$k" endpoint "$e" allowed-ips 0.0.0.0/0,::/0
	echo "peer put back, endpoint $e" ;;
show) wg show wg0 | grep -v -i 'key' ; ip -br addr show wg0 ;;
down) down ;;
*) echo "usage: wgpeer.sh up [mtu]|peer <key> [4|6]|bounce|show|down"; exit 2 ;;
esac

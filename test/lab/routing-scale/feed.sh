#!/bin/sh
# The route feed for the routing-scale measurements (A-1360, test/net TestRoutingScale): BIRD on a VM
# of its own, announcing a full dual-stack table by BGP to the box under test over a test VLAN, with
# a default route in each family that flapper.py flaps on the box's request. Run on the feed VM, as
# root, from a copy of this directory:
#
#   NIC=eth1 V4=1000000 V6=230000 sh feed.sh start|stop|status
#
# The table is synthetic and in ranges that are no one's: IPv4 /28s from 10.0.0.0/8 and IPv6 /52s
# from 2001:db8::/32, so the box's peer has its special-purpose guard off and a receive limit above
# the counts. A full table is past a million routes on IPv4 and about 230,000 on IPv6, in that
# proportion. The feed is 192.0.2.1 and 2001:db8:2122::1, AS 64513; the box is 192.0.2.2 and
# 2001:db8:2122::2, AS 64512. Nothing is installed in the feed's own kernel.
set -eu
NIC=${NIC:-eth1}
V4=${V4:-1000000}
V6=${V6:-230000}
DIR=${DIR:-/root/routing-scale}
HERE=$(cd "$(dirname "$0")" && pwd)
mkdir -p "$DIR"

case "${1:-}" in
start)
	ip link set "$NIC" up
	ip addr replace 192.0.2.1/24 dev "$NIC"
	ip -6 addr replace 2001:db8:2122::1/64 dev "$NIC" nodad
	awk -v v4="$V4" -v v6="$V6" 'BEGIN {
		print "log \"'"$DIR"'/bird.log\" { info, warning, error, fatal };"
		print "router id 192.0.2.1;"
		print "protocol device {}"
		print "protocol direct { ipv4; ipv6; interface \"'"$NIC"'\"; }"
		print "protocol static table4 { ipv4;"
		for (i = 0; i < v4; i++) printf "route 10.%d.%d.%d/28 via 192.0.2.254;\n", int(i / 4096), int(i / 16) % 256, (i % 16) * 16
		print "}"
		print "protocol static table6 { ipv6;"
		for (i = 0; i < v6; i++) printf "route 2001:db8:%x:%x000::/52 via 2001:db8:2122::fe;\n", int(i / 16), i % 16
		print "}"
		print "protocol static def4 { ipv4; route 0.0.0.0/0 via 192.0.2.254; }"
		print "protocol static def6 { ipv6; route ::/0 via 2001:db8:2122::fe; }"
		print "protocol bgp box4 { local 192.0.2.1 as 64513; neighbor 192.0.2.2 as 64512; hold time 240; keepalive time 80; ipv4 { import none; export all; next hop self; }; }"
		print "protocol bgp box6 { local 2001:db8:2122::1 as 64513; neighbor 2001:db8:2122::2 as 64512; hold time 240; keepalive time 80; ipv6 { import none; export all; next hop self; }; }"
	}' >"$DIR/bird.conf"
	bird -p -c "$DIR/bird.conf"
	if [ -f "$DIR/bird.pid" ] && kill -0 "$(cat "$DIR/bird.pid")" 2>/dev/null; then
		birdc -s "$DIR/bird.ctl" configure
	else
		bird -c "$DIR/bird.conf" -s "$DIR/bird.ctl" -P "$DIR/bird.pid"
	fi
	if ! { [ -f "$DIR/flapper.pid" ] && kill -0 "$(cat "$DIR/flapper.pid")" 2>/dev/null; }; then
		setsid python3 "$HERE/flapper.py" "$DIR/bird.ctl" </dev/null >"$DIR/flapper.log" 2>&1 &
		echo $! >"$DIR/flapper.pid"
	fi
	echo "feed up: $V4 IPv4 and $V6 IPv6 routes, flapper on UDP 7999"
	;;
stop)
	for f in flapper bird; do
		if [ -f "$DIR/$f.pid" ]; then
			pid=$(cat "$DIR/$f.pid")
			# Only the process this script started, by its recorded pid and its command line.
			if grep -q "$f" "/proc/$pid/cmdline" 2>/dev/null; then kill "$pid"; fi
			rm -f "$DIR/$f.pid"
		fi
	done
	;;
status)
	birdc -s "$DIR/bird.ctl" show protocols
	birdc -s "$DIR/bird.ctl" show route count
	;;
*) echo "usage: feed.sh start|stop|status"; exit 2 ;;
esac

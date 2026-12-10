#!/bin/sh
# The network lab's host farm (test/netlab, A-4702): runs on the farm VM, as root, from /root/netlab. Makes one
# network namespace per line of hosts.conf, each with its own MAC and addresses, on the box's networks (VLANs on
# the trunk NIC, eth1) or on the simulated internet (a bridge behind the ISP's router namespace), and runs the
# services and the traffic in them. Idempotent: "up" twice is "up" once, "down" removes everything "up" made.
#
#   sh farm.sh up | down | start [scale] | stop | status | matrix | relay-up <listen> <box> | relay-down
#
# Networks and VLANs (the box's ports are on the same VLANs, on the lab bridge with no uplink):
#   MGMT 2200, LAN 2201, DMZ 2202, PUBLIC 2203, IOT 2204, CCTV 2205, WAN 2206.
set -eu
D=${NETLAB_DIR:-/root/netlab}
R=/run/netlab
TRUNK=${TRUNK:-eth1}
HOSTS=$D/hosts.conf
AGENT=$D/netlab-agent

vid_of() {
	case $1 in
	MGMT) echo 2200 ;; LAN) echo 2201 ;; DMZ) echo 2202 ;; PUBLIC) echo 2203 ;;
	IOT) echo 2204 ;; CCTV) echo 2205 ;; WAN) echo 2206 ;; *) return 1 ;;
	esac
}

# The names in the simulated internet's DNS. The box's resolver forwards to it.
DNS_RECORDS="web1.example.net=198.51.100.130,2001:db8:f0::130
web2.example.net=198.51.100.131,2001:db8:f0::131
cloud.example.net=198.51.100.140,2001:db8:f0::140
www.example.org=203.0.113.10,2001:db8:30::10
dmz.example.org=198.51.100.2,2001:db8:20::194"

hosts() { grep -v '^[[:space:]]*#' "$HOSTS" | grep -v '^[[:space:]]*$'; }
nsexec() { ns=$1; shift; ip netns exec "$ns" "$@"; }
v6off() { sysctl -qw "net.ipv6.conf.$1.disable_ipv6=1" 2>/dev/null || true; }

ns_base() {
	ns=$1
	ip netns add "$ns" 2>/dev/null || true
	mkdir -p "/etc/netns/$ns"
	printf 'nameserver 198.51.100.153\n' >"/etc/netns/$ns/resolv.conf"
	nsexec "$ns" ip link set lo up
	nsexec "$ns" sysctl -qw net.ipv6.conf.all.accept_ra=0 net.ipv6.conf.default.accept_ra=0 \
		net.ipv6.conf.all.autoconf=0 net.ipv6.conf.default.autoconf=0 net.ipv6.conf.default.accept_dad=0
}

up() {
	mkdir -p "$R/addr"
	ip link set "$TRUNK" up
	v6off "$TRUNK"
	for v in 2200 2201 2202 2203 2204 2205 2206; do
		ip link show "v$v" >/dev/null 2>&1 || ip link add link "$TRUNK" name "v$v" type vlan id "$v"
		v6off "v$v"
		ip link set "v$v" up
	done
	ip link show nl-inet >/dev/null 2>&1 || ip link add nl-inet type bridge
	v6off nl-inet
	ip link set nl-inet up
	# The farm's own leg on the management network, for SSH to the box and the web relay.
	ip link show mg0 >/dev/null 2>&1 || ip link add link v2200 name mg0 type macvlan mode bridge
	ip link set mg0 address 02:00:5e:fd:00:01 up
	sysctl -qw net.ipv6.conf.mg0.disable_ipv6=0 net.ipv6.conf.mg0.accept_ra=0
	ip addr replace 203.0.113.241/28 dev mg0
	ip -6 addr replace 2001:db8:fd::1/64 dev mg0 nodad

	# The ISP: a router between the box's WAN and the internet bridge, routing the box's networks to it.
	ns_base isp
	if ! nsexec isp ip link show eth0 >/dev/null 2>&1; then
		ip link add link v2206 name isp-wan type macvlan mode bridge
		ip link set isp-wan netns isp
		nsexec isp ip link set isp-wan name eth0
	fi
	if ! nsexec isp ip link show eth1 >/dev/null 2>&1; then
		ip link add isp-in type veth peer name eth1 netns isp
		ip link set isp-in master nl-inet up
		v6off isp-in
	fi
	nsexec isp ip link set eth0 address 02:00:5e:ff:00:01 up
	nsexec isp ip link set eth1 address 02:00:5e:ff:00:02 up
	nsexec isp sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	nsexec isp ip addr replace 198.51.100.1/26 dev eth0
	nsexec isp ip -6 addr replace 2001:db8:ff::1/64 dev eth0 nodad
	nsexec isp ip addr replace 198.51.100.129/25 dev eth1
	nsexec isp ip addr replace 203.0.113.129/26 dev eth1
	nsexec isp ip -6 addr replace 2001:db8:f0::1/64 dev eth1 nodad
	# All of 192.0.2.0/24 goes to the box, so an attempt from the internet on an inside address meets its
	# firewall rather than the ISP's routing table.
	for p in 192.0.2.0/24 203.0.113.0/26; do nsexec isp ip route replace "$p" via 198.51.100.2; done
	for p in 2001:db8:10::/48 2001:db8:20::/48 2001:db8:30::/48 2001:db8:40::/48 2001:db8:50::/48; do
		nsexec isp ip -6 route replace "$p" via 2001:db8:ff::2
	done

	i=0
	hosts | while read -r name net mac v4 gw4 v6 gw6 listen; do
		i=$((i + 1))
		[ "$mac" != - ] || continue
		ns_base "$name"
		if ! nsexec "$name" ip link show eth0 >/dev/null 2>&1; then
			if [ "$net" = INET ]; then
				ip link add "h$i" type veth peer name eth0 netns "$name"
				ip link set "h$i" master nl-inet up
				v6off "h$i"
			else
				vid=$(vid_of "$net") || { echo "farm: $name: unknown network $net" >&2; exit 1; }
				ip link add link "v$vid" name "t$i" type macvlan mode bridge
				ip link set "t$i" netns "$name"
				nsexec "$name" ip link set "t$i" name eth0
			fi
		fi
		nsexec "$name" ip link set eth0 address "$mac" up
		nsexec "$name" sysctl -qw net.ipv6.conf.eth0.accept_ra=0 net.ipv6.conf.eth0.autoconf=0
		if [ "$v4" = dhcp ]; then
			if ! [ -f "$R/$name.udhcpc.pid" ] || ! kill -0 "$(cat "$R/$name.udhcpc.pid")" 2>/dev/null; then
				# Waits up to about 10 s for a lease, then carries on in the background and keeps trying.
				nsexec "$name" udhcpc -i eth0 -s "$D/udhcpc.script" -p "$R/$name.udhcpc.pid" -x "hostname:$name" -b -t 5 -T 2 -A 5 >/dev/null 2>&1 || true
			fi
		else
			nsexec "$name" ip addr replace "$v4" dev eth0
			nsexec "$name" ip route replace default via "$gw4"
		fi
		nsexec "$name" ip -6 addr replace "$v6" dev eth0 nodad
		nsexec "$name" ip -6 route replace default via "$gw6"
	done
	echo "farm: up, $(ip netns list | wc -l) namespaces"
}

down() {
	stop || true
	relay_down || true
	for f in "$R"/*.udhcpc.pid; do
		[ -f "$f" ] || continue
		p=$(cat "$f")
		case "$(cat "/proc/$p/cmdline" 2>/dev/null | tr '\0' ' ')" in udhcpc*) kill "$p" ;; esac
		rm -f "$f"
	done
	for ns in $(hosts | awk '$3 != "-" {print $1}') isp; do
		ip netns del "$ns" 2>/dev/null || true
		rm -rf "/etc/netns/$ns"
	done
	for l in $(ip -o link show | awk -F': ' '{print $2}' | cut -d@ -f1 | grep -E '^(h[0-9]+|t[0-9]+|isp-in|mg0|nl-inet|v220[0-6])$' || true); do
		ip link del "$l" 2>/dev/null || true
	done
	rm -rf "$R"
	echo "farm: down"
}

# Starts a recorded process and keeps its pid; stops only that pid, after reading its command line.
start_bg() {
	tag=$1
	shift
	if [ -f "$R/$tag.pid" ] && kill -0 "$(cat "$R/$tag.pid")" 2>/dev/null; then return 0; fi
	nohup "$@" >"$R/$tag.log" 2>&1 &
	echo $! >"$R/$tag.pid"
}
stop_bg() {
	tag=$1 want=$2
	[ -f "$R/$tag.pid" ] || return 0
	p=$(cat "$R/$tag.pid")
	case "$(cat "/proc/$p/cmdline" 2>/dev/null | tr '\0' ' ')" in *"$want"*) kill "$p" ;; esac
	rm -f "$R/$tag.pid"
}

start() {
	scale=${1:-1}
	mkdir -p "$R"
	# The simulated internet's DNS
	if ! [ -f "$R/dnsmasq.pid" ] || ! kill -0 "$(cat "$R/dnsmasq.pid")" 2>/dev/null; then
		set --
		for r in $DNS_RECORDS; do
			n=${r%%=*}
			for a in $(echo "${r#*=}" | tr , ' '); do set -- "$@" "--address=/$n/$a"; done
		done
		nsexec inet-dns dnsmasq --no-resolv --no-hosts --bind-interfaces --listen-address=198.51.100.153,2001:db8:f0::53 \
			--except-interface=lo --pid-file="$R/dnsmasq.pid" --log-queries --log-facility="$R/dns.log" "$@"
	fi
	start_bg serve "$AGENT" serve -hosts "$HOSTS"
	sleep 1
	start_bg gen "$AGENT" gen -hosts "$HOSTS" -profiles "$D/profiles.conf" -scale "$scale" -stats "$R/stats.json"
	echo "farm: started (scale $scale)"
}

stop() {
	stop_bg gen "netlab-agent gen"
	stop_bg serve "netlab-agent serve"
	if [ -f "$R/dnsmasq.pid" ]; then
		p=$(cat "$R/dnsmasq.pid")
		case "$(cat "/proc/$p/cmdline" 2>/dev/null | tr '\0' ' ')" in dnsmasq*) kill "$p" ;; esac
		rm -f "$R/dnsmasq.pid"
	fi
	echo "farm: stopped"
}

status() {
	echo "namespaces: $(ip netns list | wc -l)"
	for tag in serve gen relay; do
		if [ -f "$R/$tag.pid" ] && kill -0 "$(cat "$R/$tag.pid")" 2>/dev/null; then echo "$tag: running, pid $(cat "$R/$tag.pid")"; else echo "$tag: stopped"; fi
	done
	for f in "$R"/addr/*.v4; do [ -f "$f" ] && echo "lease: $(basename "$f" .v4) $(cat "$f")"; done
	[ -f "$R/stats.json" ] && "$AGENT" status -stats "$R/stats.json"
	echo "farm: load $(cut -d' ' -f1-3 /proc/loadavg), memory free $(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo) MB"
}

# The web interface through the farm: the box's management port has no route to anything but its own network,
# so a TCP relay on the farm's lab-side address forwards one port to the box's web port, and nothing else.
relay_up() {
	listen=$1 box=$2
	start_bg relay socat "TCP-LISTEN:${listen#*:},bind=${listen%:*},fork,reuseaddr" "TCP:$box"
}
relay_down() { stop_bg relay "socat"; }

case "${1:-}" in
up) up ;;
down) down ;;
start) start "${2:-1}" ;;
stop) stop ;;
status) status ;;
matrix)
	# The responders must be up; the traffic need not be.
	mkdir -p "$R"
	start_bg serve "$AGENT" serve -hosts "$HOSTS"
	sleep 1
	"$AGENT" matrix -hosts "$HOSTS" -matrix "$D/matrix.conf"
	;;
relay-up) relay_up "$2" "$3" ;;
relay-down) relay_down ;;
*) echo "usage: farm.sh up|down|start [scale]|stop|status|matrix|relay-up <addr:port> <box:port>|relay-down" >&2; exit 2 ;;
esac

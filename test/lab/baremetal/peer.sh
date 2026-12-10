#!/bin/sh
# The far end of the physical test box's cable (A-2540): network namespaces on a VLAN-aware bridge
# whose one port is the NIC cabled to the box. It runs as root on the lab host, either by hand or as the
# forced command of the key the tests log in with (SSH_ORIGINAL_COMMAND is the verb line).
#
#   peer.sh add NAME pvid:VID|trunk:VID,VID|native [ADDR...]   a namespace with one cable into the bridge
#   peer.sh exec NAME COMMAND...                                run in the namespace (waits)
#   peer.sh host COMMAND...                                     run on the host, to read the port
#   peer.sh bg NAME TAG COMMAND...                              run in the background; TAG names it for stop
#   peer.sh dhcp NAME 4|6, then dhcpout NAME 4|6                one DHCP client run, then what the server gave
#   peer.sh stop TAG                                            stop what bg started
#   peer.sh link down|up|flap SECONDS                           the port's carrier, as the box sees it
#   peer.sh frr NAME start|stop|vty [CMD]                       FRR in the namespace; start reads the
#                                                               configuration of each daemon on stdin
#   peer.sh del NAME | clear | status
#
# BRIDGE is the bridge (vmbr1), PORT its one physical port (pci). Every namespace is bm-NAME. Only things
# this script made are touched: the bridge, its port and the namespaces are the lab's to use, nothing else.
# Addresses in the repo are documentation ranges; the lab picks them in the tests, never here.
set -eu
BRIDGE=${BRIDGE:-vmbr1}
PORT=${PORT:-pci}
STATE=/run/fw-bm
FRRBIN=/usr/lib/frr
mkdir -p "$STATE"
# As a forced command the verb line is in SSH_ORIGINAL_COMMAND. It is cleared at once: the script calls
# itself for some verbs, and a child that read it again would run the same verb for ever.
if [ -n "${SSH_ORIGINAL_COMMAND:-}" ]; then
	# shellcheck disable=SC2086
	set -- $SSH_ORIGINAL_COMMAND
	unset SSH_ORIGINAL_COMMAND
fi
verb=${1:-}
[ -n "$verb" ] && shift

ns() { echo "bm-$1"; }
vh() { echo "bmh$1"; }

case "$verb" in
add)
	name=$1 mode=$2
	shift 2
	case "$name" in *[!a-z0-9]*|"") echo "bad name" >&2; exit 2 ;; esac
	[ "${#name}" -le 8 ] || { echo "name too long" >&2; exit 2; }
	# The bridge's multicast snooping off while the namespaces are there: with it on, the first neighbour
	# solicitation to a solicited-node group can go unanswered until the group is learned, a second
	# lost on every first IPv6 contact. clear puts the bridge's own value back.
	if [ ! -f "$STATE/snoop-orig" ]; then
		cat "/sys/class/net/$BRIDGE/bridge/multicast_snooping" >"$STATE/snoop-orig"
		echo 0 >"/sys/class/net/$BRIDGE/bridge/multicast_snooping"
	fi
	ip netns add "$(ns "$name")"
	ip -n "$(ns "$name")" link set lo up
	# Before the port exists, so its link-local address is not left tentative.
	ip netns exec "$(ns "$name")" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
	ip link add "$(vh "$name")" type veth peer name p0 netns "$(ns "$name")"
	ip link set "$(vh "$name")" master "$BRIDGE" up
	case "$mode" in
	native) ;;
	pvid:*)
		vid=${mode#pvid:}
		bridge vlan add vid "$vid" pvid untagged dev "$(vh "$name")"
		[ "$vid" = 1 ] || bridge vlan del vid 1 dev "$(vh "$name")"
		;;
	trunk:*)
		bridge vlan del vid 1 dev "$(vh "$name")"
		for v in $(echo "${mode#trunk:}" | tr , ' '); do bridge vlan add vid "$v" dev "$(vh "$name")"; done
		;;
	*) echo "bad mode" >&2; exit 2 ;;
	esac
	ip -n "$(ns "$name")" link set p0 up
	for a in "$@"; do
		case "$a" in *:*) nd=nodad ;; *) nd= ;; esac
		ip -n "$(ns "$name")" addr add "$a" dev p0 $nd
	done
	;;
exec)
	name=$1
	shift
	exec ip netns exec "$(ns "$name")" sh -c "$*"
	;;
dhcp)
	# dhcp NAME 4|6: one DHCP client run in the namespace, with a script that sets the address and records what
	# the server gave, and not the host's resolver (the stock script would write the host's resolv.conf).
	name=$1 fam=$2
		# Not under /run: it is mounted noexec on a Debian host.
	script=$(cd "$(dirname "$0")" && pwd)/dhc-script.sh
	cat >"$script" <<'SCRIPT'
#!/bin/sh
masklen() { n=0; for o in $(echo "$1" | tr . ' '); do while [ "$o" -gt 0 ]; do n=$((n + (o & 1))); o=$((o >> 1)); done; done; echo $n; }
case "$reason" in
BOUND|RENEW|REBIND|REBOOT)
	ip addr replace "$new_ip_address/$(masklen "$new_subnet_mask")" dev "$interface"
	[ -n "${new_routers:-}" ] && ip route replace default via "${new_routers%% *}" dev "$interface"
	env | grep '^new_' >/run/fw-bm/dhc-last-4.env
	;;
BOUND6|RENEW6|REBIND6)
	ip -6 addr replace "$new_ip6_address/$new_ip6_prefixlen" dev "$interface" nodad
	env | grep '^new_' >/run/fw-bm/dhc-last-6.env
	;;
esac
exit 0
SCRIPT
	chmod +x "$script"
	env_file=$STATE/dhc-last-$fam.env
	rm -f "$env_file"
	t0=$(date +%s)
	flag=-4
	[ "$fam" = 6 ] && flag="-6 -N"
	ip netns exec "$(ns "$name")" timeout 25 aa-exec -p unconfined dhclient -v $flag -1 -sf "$script" -pf "$STATE/dhc-$name-$fam.pid" -lf "$STATE/dhc-$name-$fam.leases" p0 >"$STATE/dhc-$name-$fam.log" 2>&1 || true
	;;
dhcpout)
	# dhcpout NAME 4|6: what the last dhcp run was given, or "no lease" and the client's log. A separate call: the
	# client daemonises inside dhcp, and a session that started one can lose its output.
	name=$1 fam=$2
	env_file=$STATE/dhc-last-$fam.env
	if [ -s "$env_file" ]; then cat "$env_file"; else echo "no lease"; tail -8 "$STATE/dhc-$name-$fam.log"; fi
	;;
host)
	# A command on the lab host itself, for reading the port: ethtool, ip -s link, bridge vlan show.
	exec sh -c "$*"
	;;
bg)
	name=$1 tag=$2
	shift 2
	[ ! -e "$STATE/$tag.pid" ] || { echo "tag $tag is running" >&2; exit 2; }
	ip netns exec "$(ns "$name")" sh -c "echo \$\$ >$STATE/$tag.pid; exec $* >$STATE/$tag.log 2>&1" </dev/null >/dev/null 2>&1 &
	sleep 0.3
	cat "$STATE/$tag.pid"
	;;
stop)
	tag=$1
	if [ -f "$STATE/$tag.pid" ]; then
		pid=$(cat "$STATE/$tag.pid")
		kill "$pid" 2>/dev/null || true
		rm -f "$STATE/$tag.pid"
	fi
	[ -f "$STATE/$tag.log" ] && cat "$STATE/$tag.log"
	rm -f "$STATE/$tag.log"
	;;
link)
	case "$1" in
	down) ip link set "$PORT" down ;;
	up) ip link set "$PORT" up ;;
	flap) ip link set "$PORT" down; sleep "$2"; ip link set "$PORT" up ;;
	*) echo "bad link verb" >&2; exit 2 ;;
	esac
	;;
frr)
	name=$1 act=$2
	shift 2
	d=$STATE/frr-$name
	case "$act" in
	start)
		mkdir -p "$d"
		# Debian's vtysh insists that root is in the frrvty group: added for the run, taken out by clear.
		if ! id -nG root | grep -qw frrvty; then usermod -aG frrvty root; touch "$STATE/frrvty-added"; fi
		cat >"$d/all.conf"
		# Sections "### daemon" split the configuration; the ones present are started.
		awk -v d="$d" '/^### /{out=d"/"$2".conf"; next} out{print > out}' "$d/all.conf"
		# As the suite's own FRR helper starts them: zebra first, each daemon alone, no mgmtd.
		for dm in zebra staticd bgpd ospfd ospf6d bfdd; do
			if [ "$dm" = zebra ] || [ -f "$d/$dm.conf" ]; then
				[ -f "$d/$dm.conf" ] || : >"$d/$dm.conf"
				ip netns exec "$(ns "$name")" "$FRRBIN/$dm" -d -u root -g root -f "$d/$dm.conf" -i "$d/$dm.pid" -z "$d/zserv.api" --vty_socket "$d" >/dev/null 2>&1
				sleep 0.4
			fi
		done
		;;
	stop)
		for p in "$d"/*.pid; do
			[ -f "$p" ] || continue
			kill "$(cat "$p")" 2>/dev/null || true
		done
		rm -rf "$d"
		;;
	vty)
		ip netns exec "$(ns "$name")" vtysh --vty_socket "$d" -c "$*"
		;;
	esac
	;;
del)
	name=$1
	for f in "$STATE"/dhc-"$name"-*.pid; do
		[ -f "$f" ] && { kill "$(cat "$f")" 2>/dev/null || true; }
	done
	rm -f "$STATE"/dhc-"$name"-* "$STATE"/dhc-last-*
	sh "$0" frr "$name" stop 2>/dev/null || true
	ip netns del "$(ns "$name")" 2>/dev/null || true
	ip link del "$(vh "$name")" 2>/dev/null || true
	;;
clear)
	for f in "$STATE"/*.pid; do
		[ -f "$f" ] || continue
		kill "$(cat "$f")" 2>/dev/null || true
		rm -f "$f"
	done
	for d in "$STATE"/frr-*; do
		[ -d "$d" ] || continue
		sh "$0" frr "${d##*/frr-}" stop
	done
	for n in $(ip netns list | sed -n 's/^bm-\([a-z0-9]*\).*/\1/p'); do sh "$0" del "$n"; done
	for l in $(ip -o link show master "$BRIDGE" | sed -n 's/^[0-9]*: \(bmh[a-z0-9]*\).*/\1/p'); do ip link del "$l" 2>/dev/null || true; done
	if [ -f "$STATE/snoop-orig" ]; then cat "$STATE/snoop-orig" >"/sys/class/net/$BRIDGE/bridge/multicast_snooping"; fi
	if [ -f "$STATE/frrvty-added" ]; then gpasswd -d root frrvty >/dev/null; fi
	rm -rf "$STATE"/*
	ip link set "$PORT" up
	;;
status)
	ip -br link show master "$BRIDGE"
	ip netns list
	ls "$STATE"
	;;
*)
	echo "usage: see the header of peer.sh" >&2
	exit 2
	;;
esac

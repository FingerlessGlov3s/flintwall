#!/bin/sh
# The router VM's side of the throughput baseline. Runs as root on the router, from /root/tp.
#   router.sh kernel                  plain kernel forwarding: no core, no nftables
#   router.sh core <fragment>...      a fresh core, configured through flint from the fragments
#   router.sh stop                    stop the core, flush the firewall, the test ports and conntrack
#   router.sh deadman <seconds>       stop everything and flush the firewall unless renewed in time
#   router.sh nic-offloads on|off     GRO, GSO and TSO on the test ports
#   router.sh show                    the compiled table, flowtable and settings, for the record
# The core runs with its own state under /root/tp/fwroot, a first config that keeps the management
# port (eth0) reachable by SSH, and --no-dhcp, so it never touches the VM's management network.
set -u
D=/root/tp
R=$D/fwroot
IN=${IN:-eth1}
OUT=${OUT:-eth2}
# The router's own addresses on the two test networks
IN4=${IN4:-192.0.2.1/24} IN6=${IN6:-2001:db8:a::1/64}
OUT4=${OUT4:-198.51.100.1/24} OUT6=${OUT6:-2001:db8:b::1/64}
FLAGS="--root $R --socket $R/api.sock --key-file $R/keys/master.key --tpm none --hostname-file $R/hostname --iproute-dir $R/iproute2 --no-dhcp --first-config $R/bootstrap/first-config.json"
# NODHCP=0 starts the core with its DHCP servers (the real-box case); otherwise --no-dhcp. A VM whose
# own kea account has a helper's uid (the net VMs' is 107, the image's pairing helper) has Kea refused,
# as its replies would be dropped: give it the image's ids with CORE_EXTRA="--kea-user 103:104" (A-5651).
[ "${NODHCP:-1}" = 0 ] && FLAGS=$(echo "$FLAGS" | sed 's/ --no-dhcp//')
# The resolver runs only with a directory for unbound, as a box's init script gives it (A-776): DNS=1,
# and the real-box case (NODHCP=0) by default. Without it /ip/dns has no effect, and says so.
[ "${DNS:-$([ "${NODHCP:-1}" = 0 ] && echo 1 || echo 0)}" = 1 ] && FLAGS="$FLAGS --dns-dir $R/dns"
# CORE_EXTRA adds flags to the core, such as a test build's --pprof-listen 127.0.0.1:6060.
CORE_EXTRA=${CORE_EXTRA:-}
# With flintwall-logd copied beside the core (and LOGD not 0), it runs too, as on a box: it owns the
# operator's log group, and the core sends it records. Its /dev/log is its own, under the root.
LOGD=${LOGD:-1}
# flintwall-connlog, copied beside the core, is the connection log, which the core runs as on a box
# (A-765): as CONNLOG_ID, with no capabilities, from /run/fwtp (which that uid can reach, as /root
# isn't), shipping to logd's socket for it there. It's the only engine (A-802), so a core is never
# started without it: it would make no records.
CONNLOG_ID=${CONNLOG_ID:-992:992}
# Every commit here raises these, and means them: the management port's zone is the first
# config's, and the lab has no default route.
ACK=${ACK:-W-FW-01,W-ADDR-IFACE}

flint() { "$D/flint" --socket "$R/api.sock" "$@"; }

stop() {
	if [ -f "$D/core.pid" ]; then
		kill "$(cat "$D/core.pid")" 2>/dev/null
		for _ in 1 2 3 4 5 6 7 8 9 10; do kill -0 "$(cat "$D/core.pid")" 2>/dev/null || break; sleep 1; done
		rm -f "$D/core.pid"
	fi
	if [ -f "$D/logd.pid" ]; then
		kill "$(cat "$D/logd.pid")" 2>/dev/null
		sleep 1
		rm -f "$D/logd.pid"
	fi
	# The daemons a core started and left running: unbound by its pid file, keepalived and conntrackd
	# by theirs, each by its own number and nothing else.
	for p in "$R/dns/unbound.pid" /run/flintwall/ha/keepalived.pid /run/flintwall/ha/conntrackd.pid; do
		[ -f "$p" ] && kill "$(cat "$p")" 2>/dev/null
	done
	# A PPP WAN's pppd outlives its core on purpose (a restarted core takes it over, A-228), so the
	# core's own are ended here: each by its pid, after reading that its command line is one the core
	# started (its hook's variables), and nothing else named pppd
	for p in $(pidof pppd 2>/dev/null); do
		tr '\0' ' ' <"/proc/$p/cmdline" 2>/dev/null | grep -q 'FLINTWALL_HOOK_KIND=pppd' && kill "$p" 2>/dev/null
	done
	for _ in 1 2 3 4 5; do pidof pppd >/dev/null 2>&1 || break; sleep 1; done
	# What a tunnel case made in the kernel: a WireGuard link, L2TP tunnels, shapers' IFBs and qdiscs
	for l in $(ip -o link show type wireguard 2>/dev/null | awk -F': ' '{print $2}'); do ip link del "$l"; done
	for t in $(ip l2tp show tunnel 2>/dev/null | awk '/^Tunnel/ {sub(",", "", $2); print $2}'); do ip l2tp del tunnel tunnel_id "$t" 2>/dev/null; done
	for l in $(ip -o link show type ifb 2>/dev/null | awk -F': ' '{print $2}' | cut -d@ -f1); do ip link del "$l"; done
	for i in "$IN" "$OUT"; do tc qdisc del dev "$i" root 2>/dev/null; tc qdisc del dev "$i" clsact 2>/dev/null; ip link set "$i" mtu 1500; done
	nft flush ruleset
	conntrack -F >/dev/null 2>&1
	# Down and up again gives each port its link-local back, which IPv6 neighbour discovery needs
	for i in "$IN" "$OUT"; do ip addr flush dev "$i"; ip link set "$i" down; done
	hostname "$(cat /etc/hostname)"
}

links() {
	for i in "$IN" "$OUT"; do ip link set "$i" up; done
}

kernel() {
	stop
	links
	ip addr add "$IN4" dev "$IN"; ip addr add "$IN6" dev "$IN" nodad
	ip addr add "$OUT4" dev "$OUT"; ip addr add "$OUT6" dev "$OUT" nodad
	sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	# The many clients behind the client, for the connection floods, as clients.flint has them
	ip route replace 203.0.113.0/24 via 192.0.2.2 dev "$IN"
	ip -6 route replace 2001:db8:c::/64 via 2001:db8:a::2 dev "$IN"
	sleep 2
	echo "ready: kernel forwarding, no ruleset ($(nft list ruleset | wc -l) lines)"
}

core() {
	stop
	rm -rf "$R"
	mkdir -p "$R/bootstrap"
	cp "$D/first-config.json" "$R/bootstrap/first-config.json"
	links
	# The PPP clients' kernel parts, which a box loads at boot (/dev/ppp is ppp_generic's)
	modprobe -a ppp_generic pppoe l2tp_ppp l2tp_netlink wireguard 2>/dev/null
	extra=$CORE_EXTRA
	if [ ! -x "$D/flintwall-connlog" ]; then
		echo "NO HELPER: $D/flintwall-connlog isn't there (run.sh setup with CONNLOG_HELPER), and a core without it makes no connection records"
		return 1
	fi
	mkdir -p /run/fwtp
	chmod 755 /run/fwtp
	cp "$D/flintwall-connlog" /run/fwtp/flintwall-connlog.new && chmod 755 /run/fwtp/flintwall-connlog.new && mv /run/fwtp/flintwall-connlog.new /run/fwtp/flintwall-connlog
	extra="$extra --connection-log-helper /run/fwtp/flintwall-connlog --connection-log-user $CONNLOG_ID"
	if [ "$LOGD" != 0 ] && [ -x "$D/flintwall-logd" ]; then
		mkdir -p "$R/logd" "$R/log"
		lx="--connlog-id $CONNLOG_ID --connlog-socket /run/fwtp/logd-connlog.sock"
		setsid "$D/flintwall-logd" --user "" --state-dir "$R/logd" --log-dir "$R/log" --socket "$R/logd.sock" \
			--dev-log "$R/dev-log" --kmsg "" $lx >"$D/logd.log" 2>&1 </dev/null &
		echo $! >"$D/logd.pid"
		for _ in 1 2 3 4 5 6 7 8 9 10; do [ -S "$R/logd.sock" ] && break; sleep 1; done
		extra="$extra --logd-socket $R/logd.sock --logd-kept $R/logd/config.json"
		extra="$extra --connection-log-logd-socket /run/fwtp/logd-connlog.sock"
	fi
	setsid "$D/flintwalld" $FLAGS $extra >"$D/core.log" 2>&1 </dev/null &
	echo $! >"$D/core.pid"
	for _ in $(seq 1 60); do [ -S "$R/api.sock" ] && flint /system/identity print >/dev/null 2>&1 && break; sleep 1; done
	hostname "$(cat /etc/hostname)"
	script=$D/case.flint
	for f in "$@"; do cat "$D/conf/$f.flint"; done >"$script"
	echo "/commit acknowledge=$ACK message=throughput" >>"$script"
	t0=$(cut -d' ' -f1 /proc/uptime)
	# flint ends a script with an error line and status 0 when its commit is refused
	if ! flint <"$script" >"$D/commit.out" 2>&1 || grep -q "^error:" "$D/commit.out"; then
		echo "COMMIT FAILED"; cat "$D/commit.out"; return 1
	fi
	t1=$(cut -d' ' -f1 /proc/uptime)
	tail -n 3 "$D/commit.out"
	hostname "$(cat /etc/hostname)"
	echo "commit-seconds=$(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.1f", b - a }') ($(wc -l <"$script") lines of flint)"
	echo "ready: core with $*$([ -f "$D/logd.pid" ] && echo ' and logd'), helper $(pidof flintwall-connlog), $(nft list table inet flintwall | wc -l) lines in table inet flintwall"
}

# deadman_kill: the deadman and its sleep, its process group (setsid made it the leader), by its pid
# file; killing the shell alone left the sleep behind
deadman_kill() {
	[ -f "$D/deadman.pid" ] && kill -TERM -- "-$(cat "$D/deadman.pid")" 2>/dev/null
	rm -f "$D/deadman.pid"
}

deadman() {
	deadman_kill
	setsid sh -c 'echo $$ >'"$D"'/deadman.pid; sleep '"$1"'; kill $(cat '"$D"'/core.pid) $(cat '"$D"'/logd.pid) 2>/dev/null; sleep 2; nft flush ruleset; echo "deadman fired $(date -u +%T)" >>'"$D"'/core.log' \
		>/dev/null 2>&1 </dev/null &
	sleep 1
	echo "deadman $(cat "$D/deadman.pid") for $1 s"
}

case "${1:-}" in
kernel) kernel ;;
core) shift; core "$@" ;;
stop) stop; echo stopped ;;
deadman) deadman "${2:-1800}" ;;
deadman-off) deadman_kill; echo "deadman off" ;;
nic-offloads)
	for i in "$IN" "$OUT"; do ethtool -K "$i" gro "$2" gso "$2" tso "$2" >/dev/null 2>&1; done
	ethtool -k "$IN" | grep -E '^(generic-receive|generic-segmentation|tcp-segmentation)-offload' | tr '\n' ' '; echo ;;
stats)
	# One line: the connection log's counters, the core's memory, conntrack's entries
	flint /firewall/connection-log stats 2>/dev/null | awk -F': *' 'NF == 2 { gsub(/^ +/, "", $1); printf "%s=%s ", $1, $2 }'
	pid=$(cat "$D/core.pid" 2>/dev/null)
	# What logd took from the core and the helper (both are "core" to logd), and what the core's
	# shipper dropped
	flint /system/logging/settings status 2>/dev/null | awk 'NR == 1 { for (i = 1; i <= NF; i++) h[i] = tolower($i) }
		NR == 2 { for (i = 1; i <= NF; i++) if (h[i] == "received-core" || h[i] == "dropped-core") printf "logd-%s=%s ", h[i], $i }'
	hpid=$(pidof flintwall-connlog 2>/dev/null | cut -d' ' -f1)
	printf 'core-rss-kb=%s helper-rss-kb=%s conntrack=%s\n' "$(awk '/^VmRSS/ {print $2}' "/proc/$pid/status" 2>/dev/null)" \
		"$(awk '/^VmRSS/ {print $2}' "/proc/${hpid:-0}/status" 2>/dev/null)" "$(conntrack -C 2>/dev/null)" ;;
droplog)
	# What logd received from the firewall's log group and lost, and the over-limit counters, if any
	flint /system/logging/settings status 2>/dev/null | awk 'NR == 1 { for (i = 1; i <= NF; i++) h[i] = tolower($i) }
		NR == 2 { for (i = 1; i <= NF; i++) if (h[i] ~ /nflog/) printf "%s=%s ", h[i], $i }'
	# What reached the firewall's rate-limited log lines, and what their limits let through (A-760)
	nft list counters table inet flintwall 2>/dev/null | awk '/counter / { n = $2 } /packets/ { for (i = 1; i < NF; i++) if ($i == "packets") p = $(i + 1)
		if (n ~ /log-seen/) s += p; if (n ~ /log-lines/) l += p; if (n ~ /log-held/) h += p; if (n ~ /log-set-full/) f += p }
		END { printf "log-seen=%d log-lines=%d log-held=%d log-set-full=%d ", s, l, h, f }'
	# A per-source budget's networks now (A-763): one element a line in the listing, each with its expiry
	n=0
	for set in $(nft list sets table inet flintwall 2>/dev/null | awk '$1 == "set" && $2 ~ /^ls_/ { print $2 }'); do
		n=$((n + $(nft list set inet flintwall "$set" | grep -o expires | wc -l)))
	done
	echo "budget-networks=$n" ;;
logged)
	# How many of the firewall's lines logd holds that have this field, such as dpt=1001
	printf 'logged-%s=%s\n' "$2" "$(flint /log/status 2>/dev/null | grep -c " $2 ")" ;;
waitwan)
	# A tunnel's or PPP session's WAN, up with an IPv4 address and a global IPv6 one, and the default
	# routes through it when it has them (scaling round 2, part C); up to 90 s
	for i in $(seq 1 90); do
		a4=$(ip -4 -o addr show dev "$2" 2>/dev/null | awk '{print $4}' | head -1)
		a6=$(ip -6 -o addr show dev "$2" scope global 2>/dev/null | awk '{print $4}' | head -1)
		[ -n "$a4" ] && [ -n "$a6" ] && break
		sleep 1
	done
	echo "wan $2 after ${i} s: ipv4 ${a4:-none} ipv6 ${a6:-none} mtu $(cat /sys/class/net/$2/mtu 2>/dev/null) default4 $(ip -4 route show default | head -1 | tr -s ' ') default6 $(ip -6 route show default | head -1 | tr -s ' ')" ;;
show)
	nft list ruleset
	nft list flowtables
	flint /firewall/settings print 2>/dev/null ;;
*) echo "usage: router.sh kernel|core <fragment>...|stop|deadman <s>|deadman-off|nic-offloads on|off|show"; exit 2 ;;
esac

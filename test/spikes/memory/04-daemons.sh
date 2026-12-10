#!/bin/sh
# Layer 5: the other daemons in the design, each started in turn so its cost shows, then loaded where
# load means something. Leaves them all running. "stop" as the argument stops them.
#
# Needs: ppp-daemon ppp-pppoe accel-ppp unbound dnsmasq radvd chrony-nts openssh dhcpcd keepalived
#        conntrack-tools wireguard-tools-wg crun net-snmp iproute2-tc busybox-static
#
# NTS_SERVER names an NTS server for chrony. Without it, chrony runs with an unreachable server, and
# the NTS code isn't exercised. The result says which.
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/topo.sh"
TABLE=daemons
D=/root/mem/run/d
CRUN=$(command -v crun)
PLACEHOLDER_MB=${PLACEHOLDER_MB:-100}
CONTAINER_MB=${CONTAINER_MB:-200}

stop_all() {
	$CRUN delete -f worstcase 2>/dev/null
	pkill -x pppd 2>/dev/null; sleep 1; pkill -x accel-pppd 2>/dev/null
	for p in unbound dnsmasq radvd chronyd keepalived conntrackd dhcpcd snmpd; do pkill -x "$p" 2>/dev/null; done
	pkill -f 'memtool hog' 2>/dev/null
	ip link del wg0 2>/dev/null
	ip link del wan0 2>/dev/null; ip link del hs0 2>/dev/null; ip link del wg-u 2>/dev/null; ip link del wan1 2>/dev/null
	ip link del lan0 2>/dev/null; ip link del ifb4 2>/dev/null
	tc qdisc del dev cts0 root 2>/dev/null
	for ns in fwt-isp fwt-hapeer fwt-wgpeer; do ip netns del "$ns" 2>/dev/null; done
}
[ "${1:-}" = stop ] && { stop_all; exit 0; }
stop_all
sleep 1
ct_topo
mkdir -p "$D"; chmod 700 "$D"
# Left by a reboot, and conntrackd refuses to start with one
rm -f "$D"/*.lock "$D"/*.sock

# Runs a command, waits for things to settle, and records what it cost
step() { # name, then the command
	name=$1; shift
	a=$(mi MemAvailable); s=$(mi Slab); an=$(mi AnonPages)
	"$@"
	st=$?
	sleep "${SETTLE:-4}"
	row "$name" "exit=$st" "avail_delta_mib=$(awk -v a="$a" -v b="$(mi MemAvailable)" 'BEGIN {printf "%.1f", (a - b) / 1024}')" "slab_delta_mib=$(awk -v a="$(mi Slab)" -v b="$s" 'BEGIN {printf "%.1f", (a - b) / 1024}')" "anon_delta_mib=$(awk -v a="$(mi AnonPages)" -v b="$an" 'BEGIN {printf "%.1f", (a - b) / 1024}')"
}

# A LAN for the services to bind to
ip link add lan0 type dummy
ip addr add 192.0.2.1/25 dev lan0
ip addr add 2001:db8:1::1/64 dev lan0 nodad
ip link set lan0 up

snap daemons-before

# --- PPPoE, IPv4 and IPv6, against a concentrator in a namespace. The concentrator is test kit.
start_pppoe() {
	modprobe -a pppoe pppox ppp_generic 2>/dev/null
	ip netns add fwt-isp
	ip -n fwt-isp link set lo up
	ip link add wan0 mtu 1508 type veth peer name s0 mtu 1508 netns fwt-isp
	ip link set wan0 up
	ip -n fwt-isp link set s0 up
	echo 'spikeuser * spikepass 198.51.100.100' >"$D/chap-secrets"
	cat >"$D/accel.conf" <<EOF
[modules]
log_file
pppoe
auth_pap
chap-secrets
ippool
ipv6_nd
ipv6_dhcp
ipv6pool

[core]
log-error=$D/accel.log
thread-count=1

[ppp]
mtu=1500
mru=1500
ipv4=require
ipv6=allow
lcp-echo-interval=10
lcp-echo-failure=3

[pppoe]
ac-name=test
interface=s0

[ipv6-pool]
2001:db8:2::/48,64
delegate=2001:db8:3::/48,56

[ipv6-dns]
[log]
log-file=$D/accel.log
level=3

[chap-secrets]
chap-secrets=$D/chap-secrets
gw-ip-address=198.51.100.99
EOF
	ip netns exec fwt-isp accel-pppd -d -p "$D/accel.pid" -c "$D/accel.conf"
	sleep 1
	plugin=$(ls /usr/lib/pppd/*/pppoe.so | head -1)
	pppd plugin "$plugin" nic-wan0 user spikeuser password spikepass noauth nodefaultroute mtu 1500 mru 1500 +ipv6 ipv6cp-use-ipaddr lcp-echo-interval 5 lcp-echo-failure 3 logfile "$D/pppd.log"
	i=0
	while [ "$i" -lt 15 ] && ! ip -4 addr show ppp0 2>/dev/null | grep -q inet; do sleep 1; i=$((i + 1)); done
}
step pppd start_pppoe
ip -4 addr show ppp0 2>/dev/null | grep -q inet && pass "ppp0 has IPv4" || fail "ppp0 has no IPv4"
ip -6 addr show ppp0 2>/dev/null | grep -q inet6 && pass "ppp0 has IPv6" || fail "ppp0 has no IPv6"

# --- unbound, with the cache sizes in the services settings
cat >"$D/unbound.conf" <<EOF
server:
	interface: 127.0.0.1
	interface: ::1
	do-ip6: yes
	chroot: ""
	username: ""
	directory: "$D"
	pidfile: "$D/unbound.pid"
	num-threads: 1
	msg-cache-size: 4m
	rrset-cache-size: 8m
	key-cache-size: 4m
	neg-cache-size: 1m
	do-not-query-localhost: no
	module-config: "iterator"
	extended-statistics: yes
remote-control:
	control-enable: yes
	control-interface: $D/unbound.ctl
	control-use-cert: no
EOF
step unbound-idle unbound -c "$D/unbound.conf"

# Fill the caches through unbound's own cache loader: synthetic rrsets until the cache is at its limit
fill_unbound() {
	awk 'BEGIN {
		print "START_RRSET_CACHE";
		for (i = 0; i < 200000; i++) {
			name = sprintf("h%d.example.test.", i);
			printf ";rrset 86400 1 0 2 0\n%s 86400 IN A 192.0.2.%d\n", name, i % 250 + 1;
		}
		print "END_RRSET_CACHE"; print "START_MSG_CACHE"; print "END_MSG_CACHE"; print "EOF";
	}' >"$D/cache.dump"
	unbound-control -c "$D/unbound.conf" load_cache <"$D/cache.dump" >/dev/null
	rm -f "$D/cache.dump"
}
step unbound-cache-full fill_unbound
rr=$(unbound-control -c "$D/unbound.conf" stats_noreset | awk -F= '$1 == "mem.cache.rrset" {print $2}')
msg=$(unbound-control -c "$D/unbound.conf" stats_noreset | awk -F= '$1 == "mem.cache.message" {print $2}')
row unbound-cache-read "rrset_bytes=$rr" "msg_bytes=$msg"
[ "${rr:-0}" -ge $((7 * 1024 * 1024)) ] && pass "unbound's rrset cache is at $rr bytes, near its 8 MiB limit" || fail "unbound's rrset cache only reached ${rr:-0} bytes"

# --- dnsmasq, DHCP only, IPv4 and IPv6, with a lease file of a busy LAN
start_dnsmasq() {
	: >"$D/leases"
	awk 'BEGIN { for (i = 0; i < 100; i++) printf "%d 02:00:00:00:00:%02x 192.0.2.%d host%d *\n", 2000000000, i, i + 10, i }' >"$D/leases"
	dnsmasq --port=0 --interface=lan0 --bind-interfaces --dhcp-range=192.0.2.10,192.0.2.120,12h --dhcp-range=2001:db8:1::100,2001:db8:1::1ff,64,12h --dhcp-leasefile="$D/leases" --pid-file="$D/dnsmasq.pid"
}
step dnsmasq start_dnsmasq

# --- radvd
cat >"$D/radvd.conf" <<EOF
interface lan0 {
	AdvSendAdvert on;
	prefix 2001:db8:1::/64 { AdvOnLink on; AdvAutonomous on; };
};
EOF
step radvd radvd -C "$D/radvd.conf" -p "$D/radvd.pid" -m logfile -l "$D/radvd.log"

# --- chrony: stop what the image started, as that's a different config
rc-service chronyd stop >/dev/null 2>&1
pkill -x chronyd 2>/dev/null
sleep 1
{
	if [ -n "${NTS_SERVER:-}" ]; then
		echo "server $NTS_SERVER iburst nts"
	else
		echo "server 192.0.2.123 iburst"
	fi
	echo "driftfile $D/chrony.drift"
	echo "ntsdumpdir $D"
	echo "cmdport 0"
	echo "pidfile $D/chronyd.pid"
} >"$D/chrony.conf"
SETTLE=10 step chronyd chronyd -f "$D/chrony.conf" -u root
row chronyd-mode "nts=$([ -n "${NTS_SERVER:-}" ] && echo yes || echo no)"

# --- dhcpcd on a second WAN, with nothing answering: both families, waiting
start_dhcpcd() {
	ip link add wan1 type veth peer name wan1p
	ip link set wan1 up
	ip link set wan1p up
	dhcpcd -q -b -f /dev/null --noipv6rs --ipv6only --ipv4only wan1 2>/dev/null || dhcpcd -q -b wan1 2>/dev/null
}
step dhcpcd start_dhcpcd

# --- WireGuard: a device, 5 configured peers, IPv6 and IPv4 tunnel addresses. Then one live peer
start_wg() {
	modprobe wireguard
	wg genkey >"$D/wg.key"
	ip link add wg0 type wireguard
	wg set wg0 listen-port 51820 private-key "$D/wg.key"
	ip addr add 198.51.100.65/28 dev wg0
	ip addr add 2001:db8:4::1/64 dev wg0 nodad
	ip link set wg0 up mtu 1420
	for i in 2 3 4 5 6; do
		wg genkey | tee "$D/wg$i.key" | wg pubkey >"$D/wg$i.pub"
		wg set wg0 peer "$(cat "$D/wg$i.pub")" allowed-ips "198.51.100.$((64 + i))/32,2001:db8:4::$i/128"
	done
}
step wireguard-5-peers start_wg
start_wg_peer() {
	ip netns add fwt-wgpeer
	ip -n fwt-wgpeer link set lo up
	ip link add wg-u type veth peer name eth0 netns fwt-wgpeer
	ip addr add 203.0.113.129/30 dev wg-u
	ip addr add 2001:db8:5::1/64 dev wg-u nodad
	ip link set wg-u up
	ip -n fwt-wgpeer addr add 203.0.113.130/30 dev eth0
	ip -n fwt-wgpeer addr add 2001:db8:5::2/64 dev eth0 nodad
	ip -n fwt-wgpeer link set eth0 up
	ip netns exec fwt-wgpeer sh -c "ip link add wg0 type wireguard; wg set wg0 private-key $D/wg2.key peer $(wg pubkey <"$D/wg.key") allowed-ips 0.0.0.0/0,::/0 endpoint [2001:db8:5::1]:51820 persistent-keepalive 25; ip addr add 198.51.100.66/32 dev wg0; ip addr add 2001:db8:4::2/128 dev wg0 nodad; ip link set wg0 up; ip route add 198.51.100.64/28 dev wg0; ip -6 route add 2001:db8:4::/64 dev wg0"
	ping -c 3 -W 2 198.51.100.66 >/dev/null 2>&1
	ping -6 -c 3 -W 2 2001:db8:4::2 >/dev/null 2>&1
}
start_wg_peer
hs=$(wg show wg0 latest-handshakes | awk '$2 > 0' | wc -l)
[ "$hs" -ge 1 ] && pass "$hs WireGuard peer has a handshake, over IPv6 outside" || fail "no WireGuard handshake"
ping -c 1 -W 2 198.51.100.66 >/dev/null 2>&1 && pass "IPv4 through the tunnel" || fail "no IPv4 through the tunnel"
ping -6 -c 1 -W 2 2001:db8:4::2 >/dev/null 2>&1 && pass "IPv6 through the tunnel" || fail "no IPv6 through the tunnel"

# --- HA: keepalived, VRRP only, and conntrackd in FTFW mode to a peer in a namespace
cat >"$D/keepalived.conf" <<EOF
global_defs {
	vrrp_version 3
	script_user root
	enable_script_security
}
vrrp_instance v4 {
	state BACKUP
	interface lan0
	virtual_router_id 51
	priority 100
	advert_int 1
	accept
	virtual_ipaddress { 192.0.2.126/25 }
}
vrrp_instance v6 {
	state BACKUP
	interface lan0
	virtual_router_id 52
	priority 100
	advert_int 1
	accept
	virtual_ipaddress { 2001:db8:1::fe/64 }
}
EOF
step keepalived keepalived --vrrp -f "$D/keepalived.conf" -p "$D/k.pid" -r "$D/kv.pid"
cat /proc/sys/net/netfilter/nf_conntrack_max >"$D/ctmax"
HASHLIMIT=$(($(cat "$D/ctmax") * 2))
conntrackd_conf() { # file local-ip peer-ip iface lockfile sock
	cat >"$1" <<EOF
General {
	HashSize 32768
	HashLimit $HASHLIMIT
	LogFile $D/conntrackd-$4.log
	Syslog off
	LockFile $5
	UNIX { Path $6 }
	NetlinkBufferSize 2097152
	NetlinkBufferSizeMaxGrowth 8388608
	Filter From Kernelspace {
		Protocol Accept { TCP UDP }
	}
}
Sync {
	Mode FTFW { }
	UDP {
		IPv4_address $2
		IPv4_Destination_Address $3
		Port 3780
		Interface $4
		SndSocketBuffer 2097152
		RcvSocketBuffer 2097152
		Checksum on
	}
}
EOF
}
start_conntrackd() {
	ip netns add fwt-hapeer
	ip -n fwt-hapeer link set lo up
	ip link add hs0 type veth peer name hs1 netns fwt-hapeer
	ip addr add 203.0.113.133/30 dev hs0
	ip link set hs0 up
	ip -n fwt-hapeer addr add 203.0.113.134/30 dev hs1
	ip -n fwt-hapeer link set hs1 up
	conntrackd_conf "$D/ctd-a.conf" 203.0.113.133 203.0.113.134 hs0 "$D/ctd-a.lock" "$D/ctd-a.sock"
	conntrackd_conf "$D/ctd-b.conf" 203.0.113.134 203.0.113.133 hs1 "$D/ctd-b.lock" "$D/ctd-b.sock"
	# The standby is test kit: on a real pair, it's on the other box
	ip netns exec fwt-hapeer conntrackd -C "$D/ctd-b.conf" -d
	sleep 1
	conntrackd -C "$D/ctd-a.conf" -d
	sleep 2
	conntrackd -C "$D/ctd-a.conf" -R
	sleep 3
	conntrackd -C "$D/ctd-a.conf" -B
}
SETTLE=8 step conntrackd start_conntrackd
ict=$(conntrackd -C "$D/ctd-a.conf" -i 2>/dev/null | wc -l)
ect=$(ip netns exec fwt-hapeer conntrackd -C "$D/ctd-b.conf" -e 2>/dev/null | wc -l)
row conntrackd-caches "internal_entries=$ict" "standby_external_entries=$ect" "kernel_entries=$(cat /proc/sys/net/netfilter/nf_conntrack_count)"
[ "$ict" -gt 0 ] && pass "conntrackd caches $ict entries" || fail "conntrackd's internal cache is empty"
# Both boxes' caches are the point of that check. The standby's memory is on the other box, so it's
# recorded and then stopped, and doesn't count against this one.
procs conntrackd-with-standby '^conntrackd$'
ip netns exec fwt-hapeer conntrackd -C "$D/ctd-b.conf" -k 2>/dev/null
sleep 2
snap conntrackd-standby-stopped
procs conntrackd-active '^conntrackd$'

# --- A container: crun with a memory limit, and a program holding part of it. The manager and shim
# aren't built yet, so they aren't in this figure.
start_container() {
	rc-service cgroups start >/dev/null 2>&1
	B=$D/bundle
	rm -rf "$B"; mkdir -p "$B/rootfs/bin"
	cp "$MEMTOOL" "$B/rootfs/bin/memtool"
	cp /bin/busybox.static "$B/rootfs/bin/busybox" 2>/dev/null
	cd "$B" && $CRUN spec >/dev/null
	sed -i -e 's|"terminal": true|"terminal": false|' -e 's|"sh"$|"/bin/memtool", "hog", "-mb", "'"$CONTAINER_MB"'"|' config.json
	sed -i 's|"resources": {|"resources": { "memory": { "limit": 268435456 },|' config.json
	$CRUN --cgroup-manager=cgroupfs run -d worstcase >"$D/crun.log" 2>&1
	cd - >/dev/null
}
SETTLE=6 step container-${CONTAINER_MB}mb start_container
cst=$($CRUN list 2>/dev/null | awk '$1 == "worstcase" {print $3}')
[ "$cst" = running ] && pass "the container is running" || { fail "container state is ${cst:-absent}"; cat "$D/crun.log"; }
cg=$(find /sys/fs/cgroup -type d -name '*worstcase*' 2>/dev/null | head -1)
[ -n "$cg" ] && row container-cgroup "memory_current_mib=$(($(cat "$cg/memory.current") >> 20))" "memory_max=$(cat "$cg/memory.max")"

# --- CAKE on the WAN, both ways, as on the reference box
start_cake() {
	modprobe -a sch_cake ifb 2>/dev/null
	tc qdisc replace dev cts0 root cake bandwidth 100mbit
	ip link add ifb4 type ifb
	ip link set ifb4 up
	tc qdisc add dev ifb4 root cake bandwidth 890mbit
}
step cake-2-qdiscs start_cake
tc -s qdisc show dev cts0 | grep -E 'memory used|^qdisc cake' >>"$RES/daemons-cake.txt"
tc -s qdisc show dev ifb4 | grep -E 'memory used|^qdisc cake' >>"$RES/daemons-cake.txt"

# --- SNMP agent: off until used in the design
step snmpd snmpd -Lf "$D/snmpd.log" -C -c /dev/null -p "$D/snmpd.pid" udp:127.0.0.1:161

# --- The Go control plane isn't finished. This is a placeholder, and the size is an assumption.
placeholder() { "$MEMTOOL" hog -mb "$PLACEHOLDER_MB" >/dev/null 2>&1 & }
step "control-plane-placeholder-${PLACEHOLDER_MB}mb" placeholder

snap daemons-all
procs daemons-all
exit "$FAILED"

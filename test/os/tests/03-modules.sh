#!/bin/sh
# T-OS-1. Every module on the allowlist loads, and features work, read back from the kernel, on IPv4
# and IPv6. modules_disabled is set. The expected list is the repo's allowlist and a list of features
# written here by hand, not anything the image reports about itself.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box
wait_settled

# set_boot_conf <preload-modules> <module-lock>: through the config. The core owns the boot file's two
# keys since A-1523 and puts them back as the config says when it starts, which is before fw-seal reads
# MODULE_LOCK, so a line written here by hand is undone by the next boot. The file is read back after
# the commit: it is what the boot's fw-modules and fw-seal read.
set_boot_conf() {
	_out=$(box "printf '%s\n' '/system/settings set preload-modules=$1 module-lock=$2' '/commit message=\"test 03: preload-modules=$1 module-lock=$2\"' | flint 2>&1")
	_conf=$(box 'cat /config/bootstrap/boot.conf')
	case "$_conf" in
	*"PRELOAD_MODULES=$1"*"MODULE_LOCK=$2"* | *"MODULE_LOCK=$2"*"PRELOAD_MODULES=$1"*) ;;
	*) fail "preload-modules=$1 module-lock=$2 didn't reach the boot file: $(echo "$_out" | tail -3 | tr '\n' ' ' | cut -c1-300); the file: $(echo "$_conf" | tr '\n' ' ')" ;;
	esac
}
restore() {
	set_boot_conf in-use yes
	reboot_box "restore"
	wait_ssh 120 || fail "no SSH after restoring"
	wait_settled
}

# The firewall, in full, with a real ruleset. nft says which expression failed if one does.
cat >"$WORK/features.nft" <<'EOF'
destroy table inet t_os_1
destroy table ip t_os_1_ip
destroy table ip6 t_os_1_ip6
table inet t_os_1 {
	set addrs4 { type ipv4_addr; flags interval; elements = { 192.0.2.0/24 } }
	set addrs6 { type ipv6_addr; flags interval; elements = { 2001:db8::/32 } }
	flowtable ft { hook ingress priority 0; devices = { lo }; }
	chain input {
		type filter hook input priority filter; policy accept;
		ct state established,related counter
		ct state new limit rate 100/second burst 5 packets counter
		meta l4proto tcp quota 1 mbytes counter
		meta l4proto tcp ct count over 1000 counter
		ip saddr @addrs4 log prefix "t4: " counter
		ip6 saddr @addrs6 log prefix "t6: " counter
		fib saddr . iif oif missing counter
		ip saddr 198.51.100.1 reject with icmp type admin-prohibited
		ip6 saddr 2001:db8:1::1 reject with icmpv6 type admin-prohibited
		tcp dport 9 reject with tcp reset
	}
	chain t_forward {
		type filter hook forward priority filter; policy accept;
		ip protocol tcp flow add @ft
		ip6 nexthdr tcp flow add @ft
		meta mark set numgen inc mod 2
	}
	chain pre {
		type filter hook prerouting priority mangle; policy accept;
		tcp dport 8080 tproxy ip to 127.0.0.1:8081
	}
	chain pre6 {
		type filter hook prerouting priority mangle; policy accept;
		tcp dport 8080 tproxy ip6 to [::1]:8081
	}
	chain nat_pre {
		type nat hook prerouting priority dstnat; policy accept;
		iifname "nosuch0" ip daddr 192.0.2.1 tcp dport 80 dnat ip to 192.0.2.2:8080
		iifname "nosuch0" ip6 daddr 2001:db8::1 tcp dport 80 dnat ip6 to [2001:db8::2]:8080
		iifname "nosuch1" tcp dport 81 redirect to :8081
	}
	chain nat_post {
		type nat hook postrouting priority srcnat; policy accept;
		oifname "nosuch0" masquerade
		oifname "nosuch1" ip saddr 192.0.2.0/24 snat ip to 198.51.100.1
		oifname "nosuch1" ip6 saddr 2001:db8::/64 snat ip6 to 2001:db8:1::1
	}
	chain syn {
		type filter hook input priority filter + 1; policy accept;
		tcp dport 81 ct state invalid,untracked synproxy mss 1460 wscale 7 timestamp sack-perm
	}
}
EOF

note "the core set: what a normal boot loads, then sealed"
ls -l "$WORK/features.nft" >/dev/null
check "sealed" 1 "$(box cat /proc/sys/kernel/modules_disabled)"

note "the USB serial drivers are loaded before the seal with no ttyUSB console named (A-3068), the way the tether drivers are"
check_has "control: the command line names no ttyUSB console" "console=" "$(box cat /proc/cmdline)"
case "$(box cat /proc/cmdline)" in
*ttyUSB*) fail "the command line names a ttyUSB console, so the check below proves nothing" ;;
*) pass "the command line names no ttyUSB console" ;;
esac
for m in usbserial ftdi_sio pl2303 cp210x ch341 cdc_acm; do
	check "$m is loaded, with the seal on" 1 "$(box "grep -c '^$m ' /proc/modules")"
done
check "control: isofs, on the list but not core, is not loaded" 0 "$(box "grep -c '^isofs ' /proc/modules")"

note "the hwmon drivers loaded, and the Super I/O sensor probe (A-2721): tried before sealing, and only a driver that binds stays"
hwmon=$(box 'for h in /sys/class/hwmon/hwmon*; do [ -r "$h/name" ] || continue; d=$(readlink "$h/device/driver" 2>/dev/null); echo "$(cat "$h/name") (${d##*/})"; done | sort | tr "\n" " "')
echo "hwmon drivers loaded: ${hwmon:-none}"
probe=$(box 'grep -a "sensors: " /var/log/flintwall-boot.log | tail -1')
check_has "the boot says what the sensor probe found" "sensors: " "$probe"
for m in it87 nct6775; do
	loaded=$(box "grep -c '^$m ' /proc/modules")
	bound=$(box "ls /sys/bus/platform/drivers/$m 2>/dev/null | grep -c '[.]'")
	if [ "$loaded" = 1 ]; then
		check "$m is loaded, so a chip is bound to it" 1 "$([ "$bound" -ge 1 ] && echo 1 || echo 0)"
		check_has "and the boot names it as bound" "$m" "$(echo "$probe" | sed -n 's/.*driver\(.*\) bound.*/\1/p')"
	else
		pass "$m isn't loaded: no chip for it here"
		case "$probe" in
		*"$m: "*) pass "the boot says it was tried" ;;
		*) fail "the boot doesn't say $m was tried: $probe" ;;
		esac
	fi
done

note "br_netfilter stays out: with it, bridged packets would reach the firewall's hooks, and A-90 says they don't"
if grep -qE '^br_netfilter( |$)' "$WORK/image/modules.allow"; then fail "br_netfilter is on the allowlist"; else pass "br_netfilter isn't on the allowlist"; fi
check "it isn't loaded" 1 "$(box 'test -e /sys/module/br_netfilter; echo $?')"
check "control: that's how a loaded module looks" 0 "$(box 'test -e /sys/module/bridge -o -e /sys/module/nf_tables; echo $?')"
check "and it isn't in the image to load" "" "$(box 'find /lib/modules -name "br_netfilter*"')"
check "control: that finds a module that is" 1 "$(box 'find /lib/modules -name "nft_ct.ko*" | wc -l')"
check "and nothing the image can load depends on it" "" "$(box 'grep -l br_netfilter /lib/modules/*/modules.dep; true')"

note "what M5's suite loaded that isn't on the list by name: each is there as a dependency of what is"
for dep in ip6_udp_tunnel:wireguard ip_tunnel:ip_gre nf_defrag_ipv4:nf_conntrack nf_defrag_ipv6:nf_conntrack nf_reject_ipv4:nft_reject_inet nf_reject_ipv6:nft_reject_inet nfnetlink:nf_tables; do
	m=${dep%%:*}
	by=${dep#*:}
	if box "test -e /sys/module/$m || find /lib/modules -name '$m.ko*' | grep -q ."; then pass "$m is in the image"; else fail "$m isn't in the image, and $by needs it"; fi
	grep -qE "^$by( |$)" "$WORK/image/modules.allow" && pass "what needs it, $by, is on the list" || fail "$by isn't on the list"
done
box 'nft -f -' <"$WORK/features.nft" 2>&1 | cut -c1-200
listing=$(box 'nft list table inet t_os_1')
for expr in 'flowtable ft' 'flow add @ft' 'numgen inc' 'tproxy ip to' 'tproxy ip6 to' 'dnat ip to' 'dnat ip6 to' 'redirect to' 'masquerade' 'snat ip to' 'snat ip6 to' 'synproxy' 'limit rate' 'quota' 'ct count' 'log prefix "t4' 'log prefix "t6' 'fib saddr' 'reject with icmp' 'reject with icmpv6' 'reject with tcp'; do
	check_has "kernel holds: $expr" "$expr" "$listing"
done
box 'nft delete table inet t_os_1'

note "conntrack and logging are real: an actual packet, on both families, leaves its mark"
out=$(box 'nft -f - <<EOF
table inet t_log {
	chain o {
		type filter hook output priority filter; policy accept;
		ip daddr 127.0.0.9 log prefix "fwlog4: " counter
		ip6 daddr ::1 meta l4proto icmpv6 log prefix "fwlog6: " counter
	}
}
EOF
ping -c 1 -W 1 127.0.0.9 >/dev/null; ping -c 1 -W 1 ::1 >/dev/null; sleep 1; dmesg | tail -20; nft delete table inet t_log')
check_has "an IPv4 log rule reached the kernel log" "fwlog4: " "$out"
check_has "an IPv6 log rule reached the kernel log" "fwlog6: " "$out"

note "what the debugging tools and DHCP need, on the core set"
cap=$(box 'tcpdump -i lo -n -c 2 "icmp or icmp6" 2>/dev/null & p=$!; sleep 1; ping -c 1 -W 1 127.0.0.1 >/dev/null; ping -c 1 -W 1 ::1 >/dev/null; sleep 1; kill $p 2>/dev/null; wait $p 2>/dev/null')
check_has "tcpdump captures an IPv4 packet, on a sealed box" "IP 127.0.0.1" "$cap"
if box 'ss -H -ltn | grep -q "^LISTEN 0 *[1-9]"'; then pass "ss reads sockets through the kernel's diag interface, with a real backlog"; else fail "ss has no diag modules: $(box 'ss -H -ltn | head -1')"; fi
check "af_packet is loaded, for DHCP" 1 "$(box 'grep -c "^af_packet " /proc/modules')"

note "sealing is real: nothing more can load"
out=$(box 'modprobe dummy 2>&1; echo "rc=$?"')
check_has "modprobe refused" "rc=1" "$out"
check_has "with the reason" "not permitted" "$out"
if box 'sysctl -q -w kernel.modules_disabled=0' 2>/dev/null; then fail "the seal could be undone"; else pass "the seal can't be undone"; fi
if box 'ip link add t_gre type gre remote 192.0.2.1' 2>/dev/null; then
	fail "control: a first GRE tunnel worked on a sealed core set, so these checks prove nothing"
	box 'ip link del t_gre'
else
	pass "control: a tunnel whose module isn't loaded fails when sealed"
fi
check "signed modules are enforced" Y "$(box cat /sys/module/module/parameters/sig_enforce)"
check "ZFS is in, from the initramfs" 1 "$(box 'test -d /sys/module/zfs && echo 1')"
check "ZFS isn't stored twice" "" "$(box 'find /lib/modules -name "zfs.ko*"')"

links() { box "ip -o link show | awk -F': ' '{ print \$2 }' | cut -d@ -f1 | sort | tr '\\n' ' '"; }
base=$(links)

# The controls take a reboot, and say nothing about the hardware, so a real box skips them.
if [ -z "${SKIP_UNSEALED:-}" ]; then
note "stray devices: none, and the controls show each setting matters"
set_boot_conf in-use no
reboot_box "not sealed, for controls"
wait_ssh 120 || fail "no SSH"
wait_settled
check "not sealed, as asked" 0 "$(box cat /proc/sys/kernel/modules_disabled)"
if box 'modprobe dummy && rmmod dummy'; then pass "control: the same load works unsealed"; else fail "control: a load failed unsealed"; fi
for case in "dummy numdummies" "ifb numifbs" "bonding max_bonds"; do
	mod=${case% *}
	param=${case#* }
	box "modprobe $mod"
	check "$mod with our $param=0 adds no device" "$base" "$(links)"
	box "rmmod $mod"
	# modprobe.d's value is the one a command line can override. This is what happens without it.
	box "modprobe $mod $param=1"
	after=$(links)
	[ "$after" != "$base" ] && pass "control: $param=1 does add one: $after" || fail "control: $param=1 added nothing"
	box "rmmod $mod"
done
box 'modprobe gre; sysctl -q net.core.fb_tunnels_only_for_init_net=2; modprobe ip_gre; modprobe ipip; modprobe sit; modprobe ip6_gre; modprobe ip6_tunnel'
check "tunnel modules add no device with the sysctl" "$base" "$(links)"
box 'rmmod ip6_gre ip6_tunnel sit ipip ip_gre; true'
box 'sysctl -q net.core.fb_tunnels_only_for_init_net=0; modprobe ip_gre; modprobe sit'
after=$(links)
[ "$after" != "$base" ] && pass "control: without it they appear: $after" || fail "control: without the sysctl nothing appeared"
fi

note "preload all: every module on the allowlist, against the repo's list"
set_boot_conf all yes
reboot_box "preload all, sealed"
wait_ssh 120 || fail "no SSH"
wait_settled
check "sealed" 1 "$(box cat /proc/sys/kernel/modules_disabled)"
box 'cat /proc/modules | cut -d" " -f1' >"$WORK/loaded.txt"
box 'cat /lib/modules/*/modules.builtin 2>/dev/null' | sed 's|.*/||; s/\.ko.*//; s/-/_/g' >"$WORK/builtin.txt"
# Watchdogs load only through wd_load, which takes the first that binds. A VM has both. coretemp
# needs a real sensor, and is checked on the real box.
loaded=0
for m in $(grep -v '^#' "$WORK/image/modules.allow" | awk 'NF { print $1 }'); do
	name=$(echo "$m" | tr '-' '_')
	if grep -qx "$name" "$WORK/loaded.txt" || grep -qx "$name" "$WORK/builtin.txt"; then
		loaded=$((loaded + 1))
		continue
	fi
	case "$m" in
	# Watchdog drivers load only by choice, and a VM has none of these chips. The sensor and memory-error drivers (A-1500) load only where their chip or controller is.
	iTCO_wdt | i6300esb | sp5100_tco | wdat_wdt | it87_wdt | w83627hf_wdt | f71808e_wdt | ipmi_watchdog | ipmi_si | coretemp | k10temp | nct6775 | it87 | ie31200_edac | igen6_edac | amd64_edac | skx_edac)
		box "modinfo $m >/dev/null" && echo "in the image, and not loaded, as expected here: $m" || fail "$m isn't in the image"
		;;
	*) fail "$m is on the allowlist and isn't loaded" ;;
	esac
done
pass "$loaded modules on the allowlist are loaded or built in"
# A-2740: every firmware file a listed NIC driver asks for is in the image. A driver with the file
# missing still loads and binds, and runs with reduced function, so only reading the file list finds it.
# Control: a name the driver never asked for is reported missing by the same test.
fwmissing() { # drivers: print each firmware file one of them asks for that the image doesn't have
	for d in "$@"; do
		for f in $(box "modinfo -F firmware $d 2>/dev/null"); do
			box "[ -e /lib/firmware/$f ] || [ -e /lib/firmware/$f.zst ] || [ -e /lib/firmware/$f.xz ]" || echo "$d: $f"
		done
	done
}
nicfw=$(box 'modinfo -F firmware r8169 | wc -l')
[ "$nicfw" -gt 0 ] && pass "r8169 asks for $nicfw firmware files, so the check has something to read" || fail "r8169 asks for no firmware, so the check below proves nothing"
missing=$(fwmissing r8169 igb igc e1000e ixgbe i40e mlx4_core mlx4_en mlx5_core virtio_net)
check "every firmware file the listed NIC drivers ask for is in the image" "" "$missing"
box "[ -e /lib/firmware/rtl_nic/no-such-file.fw ]" && fail "control: a made-up firmware name exists" || pass "control: a made-up firmware name is reported missing"
box 'grep -h "did not load" /var/log/flintwall-boot.log | tail -3' | cut -c1-200
# A-859: a fault line is an alarm, so it goes to the kernel's log at error level (<3>), which every
# console shows. Control: a routine Flintwall boot line in the same log is at warning level (<12>, facility 1).
if [ -n "$(box 'grep -h "did not load" /var/log/flintwall-boot.log')" ]; then
	check_has "the modules that did not load are an alarm, at error level" "flintwall: ALARM: modules that did not load" "$(box "dmesg -r | grep '^<11>.*modules that did not load'")"
fi
check_has "control: a routine boot line is at warning level" "flintwall: " "$(box "dmesg -r | grep -m1 '<12>.*flintwall: '")"
box 'free -m | sed -n 2p; wc -l </proc/modules'
check "no stray device with everything loaded" "$(echo "$base" | tr -s ' ')" "$(links | tr -s ' ')"

note "every interface kind, tunnel, qdisc and filter, with everything loaded and sealed"
try() {
	what=$1
	shift
	if out=$(box "$*" 2>&1); then pass "$what"; else fail "$what: $out"; fi
}
try "veth" 'ip link add t_veth0 type veth peer name t_veth1 && ip link show t_veth0 >/dev/null && ip link del t_veth0'
try "dummy" 'ip link add t_dum type dummy && ip link del t_dum'
try "bridge" 'ip link add t_br type bridge && ip link del t_br'
try "bond, 802.3ad" 'ip link add t_bond type bond mode 802.3ad && ip link del t_bond'
try "vlan" 'ip link add t_d type dummy; ip link add link t_d name t_v type vlan id 10 && ip link del t_d'
try "macvlan" 'ip link add t_d type dummy; ip link add link t_d name t_m type macvlan mode bridge && ip link del t_d'
try "vrf" 'ip link add t_vrf type vrf table 4000 && ip link del t_vrf'
try "ifb" 'ip link add t_ifb type ifb && ip link del t_ifb'
try "wireguard" 'ip link add t_wg type wireguard && wg show t_wg >/dev/null && ip link del t_wg'
try "gre" 'ip link add t_g type gre local 192.0.2.1 remote 192.0.2.2 && ip link del t_g'
try "gretap" 'ip link add t_g type gretap local 192.0.2.1 remote 192.0.2.2 && ip link del t_g'
try "ip6gre" 'ip link add t_g type ip6gre local 2001:db8::1 remote 2001:db8::2 && ip link del t_g'
try "ip6gretap" 'ip link add t_g type ip6gretap local 2001:db8::1 remote 2001:db8::2 && ip link del t_g'
try "ipip" 'ip link add t_i type ipip local 192.0.2.1 remote 192.0.2.2 && ip link del t_i'
try "sit" 'ip link add t_s type sit local 192.0.2.1 remote 192.0.2.2 && ip link del t_s'
try "ip6tnl" 'ip link add t_t type ip6tnl local 2001:db8::1 remote 2001:db8::2 && ip link del t_t'
try "vxlan, IPv4" 'ip link add t_x type vxlan id 10 local 192.0.2.1 dstport 4789 && ip link del t_x'
try "vxlan, IPv6" 'ip link add t_x type vxlan id 10 local 2001:db8::1 dstport 4789 && ip link del t_x'
try "tun" 'test -c /dev/net/tun || { mkdir -p /dev/net; mknod /dev/net/tun c 10 200; }; ip tuntap add t_tun mode tun && ip link del t_tun'
try "ppp device" 'test -c /dev/ppp'
try "pppoe" 'test -d /sys/module/pppoe && grep -q pppoe /proc/net/ptype 2>/dev/null || test -d /sys/module/pppoe'
try "l2tp, IPv4" 'ip l2tp add tunnel tunnel_id 1 peer_tunnel_id 1 encap ip local 127.0.0.1 remote 127.0.0.1 && ip l2tp del tunnel tunnel_id 1'
try "l2tp, IPv6" 'ip l2tp add tunnel tunnel_id 2 peer_tunnel_id 2 encap ip local ::1 remote ::1 && ip l2tp del tunnel tunnel_id 2'
try "cake" 'ip link add t_q type dummy; tc qdisc add dev t_q root cake bandwidth 100mbit && tc qdisc show dev t_q | grep -q cake && ip link del t_q'
try "htb and fq_codel" 'ip link add t_q type dummy; tc qdisc add dev t_q root handle 1: htb && tc class add dev t_q parent 1: classid 1:1 htb rate 10mbit && tc qdisc add dev t_q parent 1:1 fq_codel && ip link del t_q'
try "fq" 'ip link add t_q type dummy; tc qdisc add dev t_q root fq && ip link del t_q'
try "ingress, matchall, mirred, connmark" 'ip link add t_q type dummy; ip link add t_ifb type ifb; tc qdisc add dev t_q ingress && tc filter add dev t_q parent ffff: matchall action connmark action mirred egress redirect dev t_ifb && tc filter show dev t_q parent ffff: | grep -q mirred; r=$?; ip link del t_q; ip link del t_ifb; exit $r'
try "fw and u32 filters" 'ip link add t_q type dummy; tc qdisc add dev t_q root handle 1: htb; tc filter add dev t_q parent 1: protocol ip handle 1 fw classid 1:1 && tc filter add dev t_q parent 1: protocol ip u32 match ip dport 80 0xffff classid 1:1; r=$?; ip link del t_q; exit $r'
try "bbr" 'sysctl -q net.ipv4.tcp_available_congestion_control | grep -q bbr'
try "the whole firewall again" "nft -f - <<'EOF'
$(cat "$WORK/features.nft")
EOF
nft delete table inet t_os_1"
try "conntrack netlink" 'conntrack -L >/dev/null 2>&1'
try "the ESP mounts, sealed" 'mkdir -p /tmp/e && mount -t vfat -o ro /dev/sda1 /tmp/e && test -s /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI && umount /tmp/e'
try "efibootmgr works, sealed" 'efibootmgr >/dev/null'

note "which watchdog a box loads: only what it needs, once it knows"
wd_loaded() { box "for m in i6300esb iTCO_wdt sp5100_tco wdat_wdt it87_wdt w83627hf_wdt f71808e_wdt ipmi_watchdog; do grep -q \"^\$m \" /proc/modules && echo \$m; done | sort | tr '\\n' ' '" | sed 's/ $//'; }
if [ -n "${WD_DRIVER:-}" ]; then
	RECORD=$WD_DRIVER
	NO_RECORD_HAS=$WD_DRIVER
else
	RECORD=i6300esb
	NO_RECORD_HAS="i6300esb"
fi
set_boot_conf in-use yes
reboot_box "no record"
wait_ssh 120 || fail "no SSH"
wait_settled
got=$(wd_loaded)
echo "with no record: $got"
check_has "control: a box with no record probes, and finds its timer" "$NO_RECORD_HAS" "$got"
check "and it feeds every timer it found" "$(box 'ls /sys/class/watchdog | wc -l')" "$(box 'pidof watchdog | wc -w')"
check_has "and it says none is proved yet" "None is proved by a real reset yet" "$(box "grep -a watchdog: /var/log/flintwall-boot.log | tail -1")"

box "fw-platform watchdog-record $RECORD" | tail -1
reboot_box "recorded"
wait_ssh 120 || fail "no SSH"
wait_settled
check "with a record, exactly that driver is loaded" "$RECORD" "$(wd_loaded)"
check "one timer" 1 "$(box 'ls /sys/class/watchdog | wc -l')"
check "one feeder" 1 "$(box 'pidof watchdog | wc -w')"
check_has "and it says it's the recorded one" "the one recorded for this board" "$(box "grep -a watchdog: /var/log/flintwall-boot.log | tail -1")"
check_has "the record is on the OS's command line" "flintwall.watchdog=$RECORD@$(box fw-platform board-id)" "$(box cat /proc/cmdline)"
check "the hook and the OS agree on the board" "" "$(serial_since | grep -a 'is for another board')"
check_has "ZFSBootMenu's own command line has it" "flintwall.watchdog=$RECORD@" "$(box 'mkdir -p /tmp/e; mount -t vfat -o ro /dev/sda1 /tmp/e; fw-platform efi-cmdline get /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI; umount /tmp/e')"

box 'fw-platform watchdog-record w83627hf_wdt' | tail -1
reboot_box "a record for a chip that isn't here"
wait_ssh 120 || fail "no SSH"
wait_settled
check_has "a record that finds no chip falls back to probing" "$NO_RECORD_HAS" "$(wd_loaded)"
check_has "and raises an alarm" "ALARM: the recorded watchdog, w83627hf_wdt, found no chip" "$(box "cat /var/log/flintwall-boot.log | tail -6")"
[ -n "${REAL_BOX:-}" ] || check_has "and ZFSBootMenu said so too" "the recorded watchdog, w83627hf_wdt, found no chip" "$(serial_since)"

box "fw-platform watchdog-record $RECORD 00000000deadbeef" | tail -1
reboot_box "a record from another board"
wait_ssh 120 || fail "no SSH"
wait_settled
check_has "another board's record is ignored, and the box probes" "$NO_RECORD_HAS" "$(wd_loaded)"
check_has "and it says so" "is for another board" "$(box "cat /var/log/flintwall-boot.log | tail -6")"
check_has "and it is an alarm, at error level (A-859)" "flintwall: ALARM: the recorded watchdog, $RECORD@00000000deadbeef, is for another board" "$(box "dmesg -r | grep '^<11>.*is for another board'")"
[ -n "${REAL_BOX:-}" ] || check_has "as did ZFSBootMenu" "is for another board" "$(serial_since)"

box 'fw-platform watchdog-record clear' | tail -1
check_hasnt "clearing removes it" "flintwall.watchdog" "$(box 'zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT')"

note "the catalogue's features all have their modules on the list"
# A list written by hand from docs/spec/settings/, so a new feature with no module fails here.
for pair in wireguard:wireguard pppoe-client:pppoe l2tp-client:l2tp_ppp gre:ip_gre gretap:ip_gre ip6gre:ip6_gre ipip:ipip sit:sit vxlan:vxlan bridge:bridge bond:bonding vlan:8021q loopback:dummy veth:veth cake:sch_cake htb:sch_htb fq_codel:sch_fq_codel ifb:ifb flow-offload:nft_flow_offload nat:nft_chain_nat masquerade:nft_masq conntrack:nf_conntrack connection-log:nf_conntrack_netlink log:nf_log_syslog synproxy:nft_synproxy tproxy:nft_tproxy; do
	feature=${pair%:*}
	module=${pair#*:}
	if grep -qE "^$module( |$)" "$WORK/image/modules.allow"; then pass "$feature needs $module, which is listed"; else fail "$feature needs $module, which isn't on the allowlist"; fi
done

restore
results

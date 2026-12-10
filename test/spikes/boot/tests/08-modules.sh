#!/bin/sh
# Question 8: sealing, pruning, and stray devices. Installs a pruned image (1.2.0) over the signed
# update path, trials it, then tests on the running pruned box.
# Run on the Proxmox host, after 00-baseline.sh, with rootfs-1.2.0 built with PRUNE=1.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start
BUILDER=${BUILDER_ADDR:-10.90.0.22}
PRUNED=zroot/ROOT/fw-1.2.0

fresh_box "modules"
note "install and trial the pruned image"
ssh $SSH_OPTS "root@$BUILDER" "cat /root/out/flintwall-1.2.0.fwi" | box 'cat >/var/lib/flintwall/state/u.fwi'
box 'fw-update install /var/lib/flintwall/state/u.fwi; rm /var/lib/flintwall/state/u.fwi'
box "fw-update trial 1.2.0 copy"
box "reboot"
sleep 3
expect_be "$PRUNED" 90
sleep 8
[ "$(status_get bootfs)" = "$PRUNED" ] && pass "pruned image passed its trial and committed" || fail "pruned image did not commit"

echo
echo "=== sizes, on the running pruned box and the unpruned one beside it"
box "du -sb /lib/modules; find /lib/modules -name '*.ko*' | wc -l; ls -l /boot/initramfs-lts /boot/vmlinuz-lts; zfs list -o name,used,lrefer -r zroot/ROOT"

echo
echo "=== stray devices. Each control runs the module with the setting off, to prove it would appear"
box 'cat <<"EOS" | sh
links() { ip -o link | awk -F": " "{print \$2}" | cut -d@ -f1 | grep -vE "^(lo|eth0)$" | tr "\n" " "; }
try() { # try <module> [modprobe options]
	m=$1; shift
	modprobe "$@" "$m" 2>/dev/null
	echo "  $m: [$(links)]"
	rmmod "$m" 2>/dev/null
}
echo "with the settings: numdummies=0 numifbs=0 max_bonds=0"
for m in dummy ifb bonding; do try "$m"; done
echo "control, ignoring modprobe.d (kernel defaults):"
try dummy -C /dev/null; try ifb -C /dev/null; try bonding -C /dev/null
echo "fb_tunnels_only_for_init_net now: $(sysctl -n net.core.fb_tunnels_only_for_init_net)"
for m in ip_gre ipip sit vxlan l2tp_ppp pppoe wireguard tun bridge veth macvlan vrf 8021q; do modprobe $m; done
echo "  all tunnel and interface modules loaded, sysctl 2: [$(links)]"
rmmod sit ipip ip_gre ip_tunnel tunnel4 2>/dev/null
sysctl -qw net.core.fb_tunnels_only_for_init_net=0
modprobe ip_gre; modprobe ipip; modprobe sit
echo "  control, sysctl 0: [$(links)]"
rmmod sit ipip ip_gre 2>/dev/null
sysctl -qw net.core.fb_tunnels_only_for_init_net=2
EOS'

echo
echo "=== sealed, with only the small module list loaded"
box "zfs set 'org.zfsbootmenu:commandline=$BE_CMDLINE fw.seal=1' $PRUNED"
serial_mark "reboot sealed"
box reboot
sleep 3
expect_be "$PRUNED" 90
sleep 5
box 'cat <<"EOS" | sh
echo "modules_disabled: $(sysctl -n kernel.modules_disabled), modules loaded: $(wc -l </proc/modules)"
echo "try to turn it back off:"; sysctl -w kernel.modules_disabled=0 2>&1 | tail -1
echo "loading a new module:"; modprobe dummy 2>&1 | tail -1
nft add table inet t 2>&1 | tail -1; echo "nft add table rc=$?"
nft add chain inet t c 2>&1 | tail -1
echo "nft expression whose module is not loaded:"
nft add rule inet t c ct state established accept 2>&1 | tail -2
echo "mount the ESP: "; mkdir -p /tmp/e; mount -t vfat /dev/sda1 /tmp/e 2>&1 | tail -1; grep -c " /tmp/e " /proc/mounts; umount /tmp/e 2>/dev/null
free -m | sed -n 2p
EOS'
box 'fw-health; echo "health rc=$?"; zpool status -x; cat /sys/class/watchdog/watchdog0/state; efibootmgr | head -3'
[ "$(box cat /sys/class/watchdog/watchdog0/state)" = active ] && pass "watchdog active on the pruned box" || fail "no watchdog on the pruned box"
box 'efibootmgr >/dev/null' && pass "EFI variables work on the pruned box" || fail "no EFI variables on the pruned box"
box 'mkdir -p /tmp/e; mount -t vfat /dev/sda1 /tmp/e && ls /tmp/e/EFI/ZBM >/dev/null && umount /tmp/e' && pass "ESP mounts after sealing" || fail "ESP does not mount after sealing"
[ "$(box sysctl -n kernel.modules_disabled)" = 1 ] && pass "sealed after boot" || fail "not sealed"
box "lsmod | grep -q '^dummy'" && fail "module loaded after sealing" || pass "module refused after sealing"
box "lsmod | grep -q '^zfs'" && pass "zfs was loaded before the seal" || fail "zfs missing"
box "nft add rule inet t c ct state established accept 2>/dev/null" && fail "control: expression loaded after sealing" || pass "expression needing an unloaded module refused"

echo
echo "=== sealed, with everything on the allowlist preloaded: preload-modules=all"
box "zfs set 'org.zfsbootmenu:commandline=$BE_CMDLINE fw.seal=1 fw.preload=all' $PRUNED"
serial_mark "reboot sealed, all preloaded"
box reboot
sleep 3
expect_be "$PRUNED" 90
echo "kernel start to SSH: $(status_get uptime) s"
sleep 5
box 'cat <<"EOS" | sh
echo "modules_disabled: $(sysctl -n kernel.modules_disabled), modules loaded: $(wc -l </proc/modules)"
echo "kernel memory for modules, kB: $(awk "{s+=\$2} END {print s/1024}" /proc/modules)"
free -m | sed -n 2p
echo "links: $(ip -o link | awk -F": " "{print \$2}" | tr "
" " ")"
try() { if "$@" >/dev/null 2>/tmp/err; then echo "ok   $*"; else echo "FAIL $*: $(head -1 /tmp/err)"; fi; }
nft add table inet t; nft add chain inet t c "{ type filter hook forward priority 0; }"
for rule in "ct state established accept" "limit rate 10/second accept" "log prefix x" "quota 1 mbytes accept" "reject with tcp reset" "fib daddr type local accept" "numgen inc mod 2 0 accept" "ct count 10 accept" "ip saddr 192.0.2.1 meta mark set 1"; do
	try nft add rule inet t c $rule
done
nft add table ip n; nft add chain ip n p "{ type nat hook postrouting priority 100; }"; nft add chain ip n r "{ type nat hook prerouting priority -100; }"
try nft add rule ip n p masquerade
try nft add rule ip n p snat to 192.0.2.1
try nft add rule ip n r tcp dport 80 dnat to 192.0.2.1
try nft add rule ip n r tcp dport 81 redirect to :80
nft add table ip6 n6; nft add chain ip6 n6 p "{ type nat hook postrouting priority 100; }" && try nft add rule ip6 n6 p masquerade
nft add table inet s; nft add chain inet s c "{ type filter hook prerouting priority -300; }"
try nft add rule inet s c tcp dport 80 tcp flags syn notrack
try nft add rule inet s c tcp dport 80 tproxy ip to 127.0.0.1:80
nft add table inet o; nft add flowtable inet o f "{ hook ingress priority 0; devices = { eth0 }; }" && echo "ok   flowtable"
for kind in dummy wireguard bridge ifb veth bond "vrf table 10" "vxlan id 1 dstport 4789" "gre remote 192.0.2.1 local 192.0.2.2" "ipip remote 192.0.2.1 local 192.0.2.2" "sit remote 192.0.2.1 local 192.0.2.2"; do
	try ip link add t0 type $kind
	ip link del t0 2>/dev/null
done
try ip link add link eth0 name v0 type vlan id 5; ip link del v0 2>/dev/null
try ip link add link eth0 name m0 type macvlan; ip link del m0 2>/dev/null
try tc qdisc add dev eth0 root cake bandwidth 100mbit; tc qdisc del dev eth0 root 2>/dev/null
try tc qdisc add dev eth0 root handle 1: htb; tc qdisc del dev eth0 root 2>/dev/null
try tc qdisc add dev eth0 root fq_codel; tc qdisc del dev eth0 root 2>/dev/null
try sysctl -w net.ipv4.tcp_congestion_control=bbr
try sh -c "conntrack -L"
nft flush ruleset
EOS'
box 'fw-update trial 1.1.0 copy' && pass "sealed box armed a trial: wrote TRIAL.EFI and set BootNext" || fail "sealed box could not arm a trial"
box 'efibootmgr -q -N; zfs inherit org.flintwall:trial zroot/ROOT/fw-1.1.0'

echo
echo "=== module.sig_enforce=1, then lockdown=integrity: does the box still boot with ZFS?"
for extra in "module.sig_enforce=1" "lockdown=integrity" "module.sig_enforce=1 lockdown=integrity"; do
	box "zfs set 'org.zfsbootmenu:commandline=$BE_CMDLINE fw.seal=1 $extra' $PRUNED"
	serial_mark "boot with $extra"
	T0=$(date +%s)
	box reboot
	sleep 3
	if expect_be "$PRUNED" 60; then
		box 'tr " " "\n" </proc/cmdline | grep -E "sig_enforce|lockdown"; cat /sys/kernel/security/lockdown 2>/dev/null; cat /sys/module/module/parameters/sig_enforce 2>/dev/null; lsmod | grep -c "^zfs"; dmesg | grep -iE "lockdown|module verification|PKCS|tainted|signature" | cut -c1-120 | head -5; modinfo -F sig_id zfs 2>/dev/null; modinfo -F signer zfs 2>/dev/null; cat /sys/class/watchdog/watchdog0/state; efibootmgr >/dev/null && echo efibootmgr ok'
	else
		serial_since | grep -vE '^[0-9:.]+ \[ +[0-9]+\.[0-9]+\]' | cut -c14-120 | tail -15
		serial_since | grep -E 'Kernel panic|verification|signature|Lockdown' | cut -c14-140 | head -8
		fail "no boot with $extra"
		qm reset "$VMID" >/dev/null
		wait_ssh 120
	fi
	keep_evidence "08-boot-$(echo "$extra" | tr ' =.' '___')"
done

results

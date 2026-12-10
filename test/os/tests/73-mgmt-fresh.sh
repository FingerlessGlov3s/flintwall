#!/bin/sh
# The management port in the model on a fresh install (T-MGMT-5, first half; A-121, A-5131, A-5133). A box installed
# from this image with a static management address on both families and a gateway on each has, after its first
# boot, /ip/settings management-from=config, the port's address and default routes as ordinary rows, and in the
# kernel only the config's own defaults (protocol static, distance 1, metric 1000): the boot's defaults (protocol
# 243, metric 0 on IPv4 and 1024 on IPv6), which net-apply still sets first on every boot, are gone once the core
# has applied. Management is reached on both families, and
# again after a reboot. The expected values are written here from the decision, not read from the box.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start
BOX6=${BOX6:-2001:db8:90::11}
GW6=${GW6:-2001:db8:90::1}
need_checks 32
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad

note "a fresh install, static management on IPv4 and IPv6, each with a gateway"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" "mgmt-gateway6=$GW6" || results
wait_settled 120

PORT=$(box 'cat /run/flintwall/management-port' | tr -d '\r\n')
check "the boot found the management port" eth0 "$PORT"
get() { box "flint $1 2>&1" | tr -d '\r' | head -1; }
check "management-from is config on a fresh install" config "$(get '/ip/settings get management-from')"
ADDRS=$(box 'flint /ip/address print 2>&1')
ADDRS6=$(box 'flint /ipv6/address print 2>&1')
ROUTES=$(box 'flint /ip/route print 2>&1; flint /ipv6/route print 2>&1')
echo "$ADDRS" | head -8 | cut -c1-200 | sed 's/^/    addresses: /'
echo "$ROUTES" | head -8 | cut -c1-200 | sed 's/^/    routes: /'
check_has "the IPv4 address is a row" "10.90.0.11/24" "$ADDRS"
check_has "the IPv6 address is a row" "$BOX6/64" "$ADDRS6"
check_has "the rows say where they came from" "installer" "$ADDRS$(box 'flint export 2>&1' | grep -a 'management port')"
check_has "the IPv4 default is a row" "0.0.0.0/0" "$ROUTES"
check_has "the IPv6 default is a row" "::/0" "$ROUTES"

# kernel <family flag>: the main table's defaults, one per line
kernel() { box "ip $1 route show default table main" | tr -d '\r'; }
K4=$(kernel -4)
K6=$(kernel -6)
echo "$K4" | sed 's/^/    kernel v4: /'
echo "$K6" | sed 's/^/    kernel v6: /'
check "IPv4: one default in the kernel" 1 "$(printf '%s\n' "$K4" | grep -c 'default')"
check_has "IPv4: it is the config's, via the gateway at metric 1000" "default via 10.90.0.1 dev eth0 proto static metric 1000" "$K4"
check_hasnt "IPv4: the boot's default (protocol 243) is gone" "flintwall-boot" "$K4"
check_hasnt "IPv4: and not by number either" "proto 243" "$K4"
check "IPv6: one default in the kernel" 1 "$(printf '%s\n' "$K6" | grep -c 'default')"
check_has "IPv6: the config's, via the gateway at metric 1000" "default via $GW6 dev eth0 proto static metric 1000" "$K6"
check_hasnt "IPv6: the boot's default is gone" "flintwall-boot" "$K6"
check_hasnt "IPv6: and not by number" "proto 243" "$K6"
A4=$(box 'ip -4 addr show dev eth0' | tr -d '\r')
A6=$(box 'ip -6 addr show dev eth0 scope global' | tr -d '\r')
check_has "the IPv4 address with its broadcast, as the row's auto" "inet 10.90.0.11/24 brd 10.90.0.255" "$A4"
check_has "the IPv6 address" "inet6 $BOX6/64" "$A6"
check_hasnt "the IPv6 address isn't tentative" "tentative" "$A6"

note "the first ordinary commit of a fresh install needs no acknowledge (A-5190)"
# The installer's address rows name the port, so the port needs its own /interface/ethernet row, else every
# commit warns W-ADDR-IFACE twice (one per family) and is refused until acknowledged. The expected result is
# written here: nothing to do with addresses is changed, so no warning at all.
session() { box 'flint 2>&1; echo rc=$?'; }
check_has "the installer's port has an ethernet row" "eth0" "$(box 'flint /interface/ethernet print 2>&1')"
dry=$(printf '/system/identity set name=fresh73\n/commit check\n/discard\n' | session)
echo "$dry" | head -12 | cut -c1-200 | sed 's/^/    dry run: /'
check_hasnt "the dry run of an ordinary change has no W-ADDR-IFACE" "W-ADDR-IFACE" "$dry"
# A-863: the installer's management zone has role=management, so the default routes on its port (both families) do
# not make a dry run list W-FW-62. The role is read from the box, so the check cannot pass on an empty answer.
check_has "the management zone's role is management" "role:management" "$(box 'flint get /firewall/zone 2>&1' | tr -d ' ,"')"
check_hasnt "the dry run of an ordinary change has no W-FW-62" "W-FW-62" "$dry"
out=$(printf '/system/identity set name=fresh73\n/commit message="first ordinary commit"\n' | session)
check_has "the commit goes through with no acknowledge" "rc=0" "$out"
check_hasnt "and is not refused for a warning" "W-ADDR-IFACE" "$out"
check "the identity changed" fresh73 "$(box 'flint /system/identity get name 2>&1' | tr -d '\r' | head -1)"
# The control that the check can fail: the same change with the port's ethernet row taken away is warned about
# once per family, which is what a fresh install did before.
dry=$(printf '/interface/ethernet remove where default-name=eth0\n/system/identity set name=fresh73b\n/commit check\n/discard\n' | session)
echo "$dry" | head -12 | cut -c1-200 | sed 's/^/    control dry run: /'
check "control: without the ethernet row the dry run warns for both families" 2 "$(printf '%s\n' "$dry" | grep -a -c 'W-ADDR-IFACE')"
check "management still reached on IPv4 after the commit" ok "$(box 'echo ok' | tr -d '\r')"
check_has "and the first user's CLI over IPv6" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"

note "management on both families"
check "IPv4: root answers" ok "$(box 'echo ok' | tr -d '\r')"
check_has "IPv6: the first user's CLI answers" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"

note "a reboot: net-apply sets the boot's defaults first, and the core takes them away again"
reboot_box "fresh"
wait_ssh 300 || { fail "no SSH after the reboot"; results; }
wait_settled 120
K4=$(kernel -4)
K6=$(kernel -6)
check "after the reboot, IPv4: one default" 1 "$(printf '%s\n' "$K4" | grep -c 'default')"
check_has "after the reboot, IPv4: the config's" "proto static metric 1000" "$K4"
check "after the reboot, IPv6: one default" 1 "$(printf '%s\n' "$K6" | grep -c 'default')"
check_has "after the reboot, IPv6: the config's" "proto static metric 1000" "$K6"
# The control that there was something to take away: the image's net-apply writes the boot's defaults with 243.
check_has "net-apply writes the boot's defaults with protocol 243 (the image's own script)" "proto 243" "$(box 'grep -a "route replace default" /usr/libexec/flintwall/net-apply')"
check_has "IPv6 after the reboot: the first user's CLI answers" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"

results

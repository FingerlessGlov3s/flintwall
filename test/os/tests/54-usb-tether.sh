#!/bin/sh
# USB tethering on the sealed image (A-3077 to A-3083). The tether drivers are core modules, loaded
# by fw-modules at every boot before the seal, so a phone plugged in after boot makes its interface
# with no module load. A standby /interface/usb-tether row commits with no phone, raises no alarm, and
# with expect-present=yes raises usb-tether-missing.
#
# The phone part needs a USB network device in the box's VM, which only Proxmox's root can give it
# (QEMU's usb-net, through the VM's args). With TETHER_QEMU=1 the owner has added, as root:
#   args: -netdev user,id=tn,restrict=on,net=192.0.2.0/24,host=192.0.2.1,dhcpstart=192.0.2.15,ipv6-net=2001:db8:5a::/64 -device usb-net,netdev=tn,bus=uhci.0,mac=02:00:5e:10:00:54
# and the test checks the device unconfigured (down, no address, both families), then configured by a
# row matching QEMU's ids (0525:a4a2): up, a DHCPv4 lease from 192.0.2.0/24 and a SLAAC address in
# 2001:db8:5a::/64, and the box's own ping to the user-mode gateway on each family. Without it, that
# part is a GAP. The emulated-phone hotplug, failover and each driver are the net test's
# (TestUSBTetherStandbyBackupWAN), on a net VM.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box
wait_settled

commit() {
	_msg=$1
	shift
	_in=""
	for _c in "$@"; do _in="$_in '$_c'"; done
	box "printf '%s\n' $_in '/commit message=\"$_msg\"' | flint 2>&1"
}

# The drivers: loaded at boot, and the kernel sealed.
mods=$(box 'cat /proc/modules' | awk '{print $1}')
for m in usbnet cdc_ether rndis_host cdc_ncm ipheth; do
	check_has "$m is loaded at boot" "
$m
" "
$mods
"
done
check "the kernel is sealed" "1" "$(box cat /proc/sys/kernel/modules_disabled)"
check_hasnt "no tether driver is blocked from autoload" "install usbnet" "$(box cat /etc/modprobe.d/flintwall.conf)"
# Control: a module that loads only on request is not loaded on a box with no tunnel.
check_hasnt "wireguard is not loaded with no tunnel (control)" "
wireguard
" "
$mods
"

# A standby row with no phone: commits, shows no device, no alarm.
# Control first: the same row with its interface in no zone is refused (an unzoned interface is a
# warning that needs acknowledging), and nothing is committed. The check reads the refusal.
out=$(commit "test 54: unzoned tether" '/interface/usb-tether add name=tether0' '/ip/dhcp-client add interface=tether0 default-route-distance=5' '/ipv6/settings/interface add interface=tether0 accept-ra=2')
check_has "the row with its interface in no zone is refused (control)" "W-FW-01" "$out"
check_has "and says it is not committed (control)" "not committed" "$out"
check_hasnt "and is not applied (control)" "applied" "$out"
# A tether is configured as any port is: in a zone, in the same commit.
out=$(commit "test 54: standby tether" '/interface/usb-tether add name=tether0' '/firewall/zone add name=TETHER interfaces=tether0 role=wan' '/ip/dhcp-client add interface=tether0 default-route-distance=5' '/ipv6/settings/interface add interface=tether0 accept-ra=2')
check_has "the standby row commits: applied" "applied" "$out"
check_hasnt "and carries no error or refusal" "not committed" "$out"
check_hasnt "and no error code" "error" "$out"
sleep 5
st=$(box 'flint status /interface/usb-tether tether0 2>&1')
qemu=$(box 'grep -l a4a2 /sys/bus/usb/devices/*/idProduct 2>/dev/null')
if [ -z "$qemu" ]; then
	check_hasnt "the row reads back (not an error)" "no row" "$st"
	check_has "with no phone, its state is no-device" "no-device" "$st"
	check_hasnt "a standby raises no alarm" "usb-tether-missing" "$(box 'flint get /system/health 2>&1')"
	out=$(commit "test 54: expect the phone" '/interface/usb-tether set tether0 expect-present=yes')
	check_has "expect-present=yes commits: applied" "applied" "$out"
	sleep 10
	check_has "expect-present=yes with no phone raises the alarm" "usb-tether-missing:tether0" "$(box 'flint get /system/health 2>&1')"
	gap "no USB network device in the box's VM (TETHER_QEMU): the device part is the net test's"
else
	# The device was there from boot. First the control: with no row matching it, nothing.
	out=$(commit "test 54: the row for another phone" '/interface/usb-tether set tether0 serial=NOSUCH')
	check_has "the row for another phone commits: applied" "applied" "$out"
	sleep 5
	dev=$(box 'for n in /sys/class/net/*; do d=$(readlink $n/device/driver 2>/dev/null); case $d in *rndis_host|*cdc_ether) basename $n;; esac; done' | head -1)
	check_hasnt "the unmatched device is down" ",UP" "$(box "ip link show $dev")"
	check_hasnt "and has no address on either family" "inet" "$(box "ip addr show dev $dev")"
	out=$(commit "test 54: the row for QEMU's device" '/interface/usb-tether set tether0 serial= vendor-id=0525 product-id=a4a2')
	check_has "the row for QEMU's device commits: applied" "applied" "$out"
	sleep 30
	check_has "the matched device is tether0, running" "running" "$(box 'flint status /interface/usb-tether tether0 2>&1')"
	check_has "a DHCPv4 lease" "inet 192.0.2." "$(box 'ip -4 addr show dev tether0')"
	check_has "a SLAAC address" "inet6 2001:db8:5a:" "$(box 'ip -6 addr show dev tether0')"
	box 'ping -c2 -W2 -I tether0 192.0.2.1' >/dev/null && pass "IPv4 over the tether" || fail "IPv4 over the tether"
	box 'ping -6 -c2 -W2 -I tether0 2001:db8:5a::2' >/dev/null && pass "IPv6 over the tether" || fail "IPv6 over the tether"
fi
out=$(commit "test 54: tidy" '/interface/usb-tether remove tether0' '/firewall/zone remove where name=TETHER' '/ip/dhcp-client remove where interface=tether0' '/ipv6/settings/interface remove where interface=tether0')
check_has "the tidy commit is applied" "applied" "$out"
check_hasnt "and the row is gone" "tether0" "$(box 'flint get /interface/usb-tether 2>&1')"
results

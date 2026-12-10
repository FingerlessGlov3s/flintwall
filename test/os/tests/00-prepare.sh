#!/bin/sh
# Gets VM 902 ready: a display as well as the serial port, a second network port on a private
# bridge of its own, and no disc. Run on the Proxmox host. The bridge is runtime only.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30

# A second, empty network for addressing tests: IPv6 and DHCP. Nothing else is on it but the builder.
if ! ip link show vmbr902 >/dev/null 2>&1; then
	ip link add vmbr902 type bridge
	ip addr add 10.92.0.1/24 dev vmbr902
	ip -6 addr add 2001:db8:92::1/64 dev vmbr902 nodad
	ip link set vmbr902 up
fi
# One disk to start from. The tests that want a second add it. One controller for all of them: with
# virtio-scsi-single each disk has its own, and they probe in parallel, so /dev/sda can be either from
# boot to boot. That's real, and the README says what it means for an answer file.
qm set "$VMID" --scsihw virtio-scsi-pci >/dev/null
qm set "$VMID" --delete scsi1 >/dev/null 2>&1
qm set "$VMID" --delete scsi2 >/dev/null 2>&1
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do
	case "$(qm config "$VMID" | sed -n "s/^$u: //p")" in
	*vm-$VMID-disk-1*) qm set "$VMID" --scsi0 "$DISK_STORE:vm-$VMID-disk-1" >/dev/null ;;
	*) qm set "$VMID" --delete "$u" >/dev/null 2>&1 ;;
	esac
done
# No serial left behind by a test that set one, and none of its ports.
vol=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
[ -z "$vol" ] || qm set "$VMID" --scsi0 "$vol" >/dev/null
qm set "$VMID" --delete net2 >/dev/null 2>&1
qm set "$VMID" --delete net3 >/dev/null 2>&1
# Its hardware address kept, if it has one, as the answers name the management port by it.
m=$(mac_of net1)
qm set "$VMID" --vga std --net1 "virtio${m:+=$m},$(lab_bridge vmbr902)" >/dev/null
# The builder serves DHCP on this bridge in test 06. A runner's builder has its NIC from its own setup.
if [ -n "$BUILDER_VMID" ]; then
	[ -n "$(qm config "$BUILDER_VMID" | sed -n 's/^net1: //p')" ] || qm set "$BUILDER_VMID" --net1 "virtio,$(lab_bridge vmbr902)" >/dev/null
fi
qm config "$VMID" | grep -E '^(vga|net|scsi|serial|machine|bios|watchdog|boot)'
ls -l "$ISO_DIR/$ISO"
lab_prepare

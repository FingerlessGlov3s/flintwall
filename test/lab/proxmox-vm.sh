#!/bin/sh
# Builds a disposable Alpine VM for the M0 spikes on a Proxmox host. Run on the host, as root.
#
#   PUBKEY="ssh-ed25519 AAAA..." WAN_IF=vmbr0 LAB_PREFIX=192.0.2 sh proxmox-vm.sh
#
# LAB_PREFIX is the first three octets of the private bridge's /24 and has no default: the bridge
# is 192.0.2.0/24 in the example, with the host at .1 and this VM at .10. The other lab scripts
# (test/os, test/spikes/boot) default to a bridge of 10.90.0.0/24 (LAB_PREFIX=10.90.0) and take
# their own addresses from the environment, so set the same prefix there if you use them.
#
# The VM's resolver is NAMESERVER, or the host's own first one. No public resolver is built in.
#
# The VM sits on its own private bridge, with NAT out through WAN_IF, so it takes no DHCP lease
# from the network the host is on. The bridge and NAT are runtime only, and a host reboot removes
# them: nothing is written to /etc/network/interfaces.
#
# This turns IPv4 forwarding on in the host, which a host reboot undoes. The script says what the
# setting was before it ran.
#
# Remove it all with:  qm destroy 901; nft delete table ip flintwall_lab; ip link del vmbr90
# and, if the host did not forward before (the script printed it), sysctl -w net.ipv4.ip_forward=0
set -eu

: "${PUBKEY:?set PUBKEY to your SSH public key}"
: "${WAN_IF:?set WAN_IF to the host interface that reaches the internet}"
# Three dotted octets only, so nothing odd reaches the address and nft commands below.
bad=1
case "${LAB_PREFIX:-}" in
	*[!0-9.]* | "" | .* | *. | *..* | *.*.*.*) ;;
	*.*.*) bad= ;;
esac
[ -z "$bad" ] || { echo "set LAB_PREFIX to the first three octets of the lab bridge's /24, for example 192.0.2" >&2; exit 1; }
ID=${ID:-901}
IMG=${IMG:-generic_alpine-3.24.1-x86_64-uefi-cloudinit-r0.qcow2}
NAMESERVER=${NAMESERVER:-$(awk '/^nameserver/ { print $2; exit }' /etc/resolv.conf)}
: "${NAMESERVER:?set NAMESERVER: the host has no resolver to copy}"
URL=https://dl-cdn.alpinelinux.org/alpine/v3.24/releases/cloud/$IMG

if ! ip link show vmbr90 >/dev/null 2>&1; then
	ip link add vmbr90 type bridge
	ip addr add $LAB_PREFIX.1/24 dev vmbr90
	ip link set vmbr90 up
fi
echo "net.ipv4.ip_forward was $(sysctl -n net.ipv4.ip_forward) on this host before this script"
sysctl -qw net.ipv4.ip_forward=1
nft list table ip flintwall_lab >/dev/null 2>&1 || nft -f - <<EOF
table ip flintwall_lab {
	chain post {
		type nat hook postrouting priority 100;
		ip saddr $LAB_PREFIX.0/24 oifname "$WAN_IF" masquerade
	}
}
EOF

[ -f "/var/lib/vz/$IMG" ] || curl -fsSL --max-time 300 -o "/var/lib/vz/$IMG" "$URL"

if qm status "$ID" >/dev/null 2>&1; then
	# Ours from an earlier run is fine. Another VM with this id is not, and must not read as success.
	if qm config "$ID" | grep -q '^name: flintwall-m0$'; then
		echo "VM $ID already exists"
		exit 0
	fi
	echo "VM $ID exists and is not this script's (its name is not flintwall-m0): set ID to a free one" >&2
	exit 1
fi

KEYFILE=$(mktemp)
printf '%s\n' "$PUBKEY" >"$KEYFILE"

# 4 GB matches the minimum hardware in the spec
qm create "$ID" --name flintwall-m0 --memory 4096 --cores 4 --cpu host --machine q35 --bios ovmf \
	--ostype l26 --net0 virtio,bridge=vmbr90 --serial0 socket --vga serial0 \
	--scsihw virtio-scsi-single --onboot 0
qm set "$ID" --efidisk0 local-lvm:1,efitype=4m,pre-enrolled-keys=0
qm importdisk "$ID" "/var/lib/vz/$IMG" local-lvm
qm set "$ID" --scsi0 "local-lvm:vm-$ID-disk-1" --boot order=scsi0
qm resize "$ID" scsi0 16G
qm set "$ID" --ide2 local-lvm:cloudinit --ipconfig0 ip=$LAB_PREFIX.10/24,gw=$LAB_PREFIX.1 \
	--nameserver "$NAMESERVER" --ciuser root --sshkeys "$KEYFILE"
rm -f "$KEYFILE"
qm start "$ID"

echo "Started. Reach it with: ssh -J root@<proxmox-host> root@$LAB_PREFIX.10"
echo "Then, in the VM: apk add linux-lts, reboot, and see test/spikes/README.md"

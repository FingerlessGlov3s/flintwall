#!/usr/bin/env bash
# Names a lab VM's test NICs by MAC, so eth1 is the first test NIC, eth2 the second and so on, whatever
# order the drivers probe in (virtio, e1000, e1000e, 8139cp take PCI slots out of the order Proxmox
# numbers them). Tests name ports (labNICs in test/net/set1_linux_test.go: eth1 virtio_net, eth2 e1000,
# eth3 e1000e, eth4 8139cp; TestRenamedPortsInOneCommit uses eth1 to eth5).
#
#   VM=root@<vm> SSH=/c/Windows/System32/OpenSSH/ssh.exe bash test/lab/setup-nic-names.sh <mac-of-eth1> <mac-of-eth2> ...
#
# The MACs are the VM's net1.. NICs from its Proxmox config (they stay out of the repo). The names are
# set now and at every boot (/etc/local.d/nic-names.start, with the local service on). Idempotent.
set -eu
: "${VM:?set VM=root@<vm>}"
SSH=${SSH:-ssh}
[ $# -ge 1 ] || { echo "give the MACs of eth1, eth2, ... in order" >&2; exit 2; }
macs=$(echo "$*" | tr 'A-Z' 'a-z')

$SSH -o BatchMode=yes "$VM" sh -eu <<EOF
macs="$macs"
{
	echo '#!/bin/sh'
	echo "macs=\"$macs\""
	cat <<'SCRIPT'
i=1
for m in \$macs; do
	dev=\$(grep -l -i "^\$m\$" /sys/class/net/*/address 2>/dev/null | head -1 | cut -d/ -f5)
	[ -n "\$dev" ] && [ "\$dev" != "eth\$i" ] && ip link set dev "\$dev" down && ip link set dev "\$dev" name "tmpnic\$i"
	i=\$((i+1))
done
i=1
for m in \$macs; do
	dev=\$(grep -l -i "^\$m\$" /sys/class/net/*/address 2>/dev/null | head -1 | cut -d/ -f5)
	[ "\$dev" = "tmpnic\$i" ] && ip link set dev "\$dev" name "eth\$i"
	i=\$((i+1))
done
SCRIPT
} >/etc/local.d/nic-names.start
chmod +x /etc/local.d/nic-names.start
rc-update add local default >/dev/null 2>&1 || true
sh /etc/local.d/nic-names.start
ip -br link
EOF

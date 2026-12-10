#!/bin/sh
# The test ISP VM for the PPPoE and L2TP load runs (scaling round 2, part C): a Linux PPPoE and L2TP
# server (accel-ppp) on a multi-core VM of its own, on a test VLAN shared with the router VM's WAN
# NIC, so the server is never what's measured. Made through the Proxmox API (test/os/pveapi.py) as a
# linked clone of the lab's Alpine template, and set up over SSH. Run from the dev machine:
#   PVE_API_ENV=<file> VMID=9121 TEMPLATE=9100 KEYS_FROM=9101 MGMT_IP=<address>/<len> MGMT_GW=<gw> \
#   MGMT_TAG=<management VLAN> TEST_TAG=<test VLAN> NAMESERVER=<lab resolver> sh test/lab/make-isp-vm.sh create|setup|stop
#   create   clone, size (6 vCPUs, 8 GB), a virtio test NIC with 4 queues on TEST_TAG, start
#   setup    packages (accel-ppp, iperf3, wireguard-tools, tcpdump, gcc) and sysctls; nothing started.
#            If the packages brought a newer kernel it reboots: run setup again once it is back
#   stop     shut it down; it's kept, stopped, for the next run
# The ISP's own config is written at run time by test/lab/throughput/ispd.sh, with throwaway lab-only
# accounts. Nothing here names a host: the addresses and VLANs come from the environment.
set -eu
# pwd -W gives Git Bash on Windows a path Python can open
HERE=$(cd "$(dirname "$0")" && { pwd -W 2>/dev/null || pwd; })
export MSYS_NO_PATHCONV=1
api() { python "$HERE/../os/pveapi.py" "$@"; }
: "${VMID:=9121}" "${TEMPLATE:=9100}" "${KEYS_FROM:=9101}" "${NODE:=${PVE_NODE:?set PVE_NODE to the name of the Proxmox node}}"
SSH=${SSH:-ssh}

case "${1:-}" in
create)
	: "${MGMT_IP:?}" "${MGMT_GW:?}" "${MGMT_TAG:?}" "${TEST_TAG:?}" "${NAMESERVER:?set NAMESERVER to the lab resolver}"
	if api status "$VMID" >/dev/null 2>&1; then echo "VM $VMID exists already"; exit 1; fi
	api call POST "/nodes/$NODE/qemu/$TEMPLATE/clone" newid="$VMID" name=flintwall-isp1 pool=flintwall full=0 >/dev/null
	# The SSH keys the other lab VMs take, as the API keeps them (URL-encoded)
	keys=$(api call GET "/nodes/$NODE/qemu/$KEYS_FROM/config" | python -c 'import json, sys; print(json.load(sys.stdin)["sshkeys"])')
	api set "$VMID" --cores 6 --memory 8192 --ipconfig0 "ip=$MGMT_IP,gw=$MGMT_GW" --nameserver "$NAMESERVER" \
		--sshkeys "$keys" --net0 "virtio,bridge=vmbr0,tag=$MGMT_TAG" --net1 "virtio,bridge=vmbr0,tag=$TEST_TAG,queues=4" \
		--description "Test ISP for Flintwall's PPPoE and L2TP load runs (test/lab/make-isp-vm.sh)"
	api power "$VMID" start
	echo "VM $VMID created and started"
	;;
setup)
	: "${MGMT_IP:?}"
	h=root@${MGMT_IP%/*}
	"$SSH" -o BatchMode=yes -o StrictHostKeyChecking=accept-new "$h" '
		apk add -q accel-ppp iperf3 wireguard-tools tcpdump gcc musl-dev linux-headers python3 conntrack-tools iproute2 ethtool >/dev/null &&
		echo flintwall-isp1 >/etc/hostname && hostname flintwall-isp1 &&
		printf "pppoe\nl2tp_ppp\nl2tp_netlink\nppp_generic\n" >/etc/modules-load.d/isp.conf &&
		printf "net.ipv4.ip_forward=1\nnet.ipv6.conf.all.forwarding=1\n" >/etc/sysctl.d/isp.conf && sysctl -q -p /etc/sysctl.d/isp.conf
		# The packages can bring a newer linux-lts than the template booted, whose modules are then
		# the only ones on disk: boot it and load them
		if [ ! -d /lib/modules/$(uname -r) ]; then echo "rebooting into $(ls /lib/modules)"; reboot; exit 0; fi
		modprobe -a pppoe l2tp_ppp l2tp_netlink ppp_generic &&
		echo "ready: $(hostname), $(nproc) CPUs, kernel $(uname -r), $(apk info -v accel-ppp 2>/dev/null | head -1)"'
	;;
stop)
	api power "$VMID" shutdown || api power "$VMID" stop
	api status "$VMID"
	;;
*) echo "usage: make-isp-vm.sh create|setup|stop"; exit 2 ;;
esac

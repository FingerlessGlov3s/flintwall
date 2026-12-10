#!/bin/sh
# The network lab (docs/spec/12-testing.md, Network lab; test/netlab/README.md; A-4700 to A-4704): a Flintwall box
# VM with six test ports, and one host farm VM whose namespaces play every simulated host on the box's networks and
# on a simulated internet, with steady, low-rate traffic, so the box's log, connections, NAT, counters, history,
# dashboard and map fill with real data. Run from the dev machine; everything goes through the Proxmox API
# (test/os/pveapi.py) and SSH to the farm, and from the farm to the box's management port.
#
#   sh test/netlab/netlab.sh create        the two VMs (farm: linked clone of the Alpine template; box: empty)
#   sh test/netlab/netlab.sh setup         the farm's packages, the lab's files and its namespaces
#   sh test/netlab/netlab.sh install-box   installs the image (ISO=<storage volume>) on the box with an answer file
#   sh test/netlab/netlab.sh configure     the netlab-small fixture typed into the box's CLI, one commit
#   sh test/netlab/netlab.sh start [scale] the services and the traffic (scale multiplies every rate)
#   sh test/netlab/netlab.sh stop | status | matrix
#   sh test/netlab/netlab.sh relay         the box's web interface on the farm's lab address, port 8443
#   sh test/netlab/netlab.sh cli [line]    the box's CLI as admin (stdin or one line)
#   sh test/netlab/netlab.sh down          stops everything on the farm and removes its namespaces; VMs stopped
#   sh test/netlab/netlab.sh up            starts the VMs, the namespaces, the relay and the traffic again
#   sh test/netlab/netlab.sh destroy       removes both VMs and the lab's ISOs: frees everything
#
# The lab's own values (the farm's management address and gateway, the management VLAN, a resolver) come from
# NETLAB_ENV (default ~/.flintwall-lab/netlab.env: FARM_IP=<addr>/<len> FARM_GW MGMT_TAG NAMESERVER), and the
# passwords it makes from ~/.flintwall-lab/netlab-secrets.env, so nothing here names the lab. Proxmox's
# credentials come from PVE_API_ENV, as for test/os. Nothing here prints a password.
set -eu
HERE=$(cd "$(dirname "$0")" && { pwd -W 2>/dev/null || pwd; })
REPO=$(cd "$HERE/../.." && { pwd -W 2>/dev/null || pwd; })
export MSYS_NO_PATHCONV=1
api() { python "$REPO/test/os/pveapi.py" "$@"; }
# A new temporary directory, spelt so that Windows programs (go, scp.exe, python) read it too, as
# MSYS_NO_PATHCONV=1 stops Git Bash from translating /tmp paths for them
wtmp() { _d=$(mktemp -d) && (cd "$_d" && { pwd -W 2>/dev/null || pwd; }); }
NETLAB_ENV=${NETLAB_ENV:-$HOME/.flintwall-lab/netlab.env}
SECRETS=${NETLAB_SECRETS:-$HOME/.flintwall-lab/netlab-secrets.env}
[ -f "$NETLAB_ENV" ] && . "$NETLAB_ENV"
: "${PVE_API_ENV:?set PVE_API_ENV to the Proxmox credentials file}" "${FARM_IP:?set FARM_IP in $NETLAB_ENV}"
NODE=${PVE_NODE:-$(sed -n 's/^PVE_NODE=//p' "$PVE_API_ENV" | tr -d "\"'")}
FARM_VMID=${FARM_VMID:-9201} BOX_VMID=${BOX_VMID:-9200} TEMPLATE=${TEMPLATE:-9100} KEYS_FROM=${KEYS_FROM:-9101}
BRIDGE=${BRIDGE:-vmbr1} STORE=${STORE:-local-zfs} ISO_STORE=${ISO_STORE:-local}
ISO=${ISO:-$ISO_STORE:iso/flintwall-netlab.iso} ANSWER_ISO=flintwall-netlab-answer.iso
SSH=${SSH:-ssh} SCP=${SCP:-scp}
FARM=root@${FARM_IP%/*}
BOX=203.0.113.242 BOX6=2001:db8:fd::2
TRUNKS="2200;2201;2202;2203;2204;2205;2206"
SSHO="-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10"
farm() { $SSH $SSHO "$FARM" "$@"; }
# The box, as admin, from the farm (the box's management network is the farm's alone).
boxcli() { farm "ssh -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/root/netlab/box_known_hosts admin@$BOX $*"; }

secrets() {
	if [ ! -f "$SECRETS" ]; then
		umask 077
		pw() { python -c "import secrets,string; a=string.ascii_letters+string.digits; print(''.join(secrets.choice([c for c in a if c not in 'Il1O0']) for _ in range(20)))"; }
		printf 'ADMIN_PW=%s\nALICE_PW=%s\nBOB_PW=%s\nCAROL_PW=%s\n' "$(pw)" "$(pw)" "$(pw)" "$(pw)" >"$SECRETS"
	fi
	. "$SECRETS"
}

wait_stopped() {
	_t=0
	while [ "$(api status "$1")" != "status: stopped" ]; do
		_t=$((_t + 5))
		[ "$_t" -lt "$2" ] || return 1
		sleep 5
	done
}

wait_farm() {
	_t=0
	until farm true 2>/dev/null; do
		_t=$((_t + 5))
		[ "$_t" -lt 300 ] || { echo "netlab: the farm doesn't answer SSH"; return 1; }
		sleep 5
	done
}

create() {
	: "${FARM_GW:?}" "${MGMT_TAG:?}" "${NAMESERVER:?}"
	if api status "$FARM_VMID" >/dev/null 2>&1; then
		echo "netlab: VM $FARM_VMID exists"
	else
		api call POST "/nodes/$NODE/qemu/$TEMPLATE/clone" newid="$FARM_VMID" name=flintwall-netlab-farm pool=flintwall full=0 >/dev/null
		keys=$(api call GET "/nodes/$NODE/qemu/$KEYS_FROM/config" | python -c 'import json, sys; print(json.load(sys.stdin)["sshkeys"])')
		api set "$FARM_VMID" --cores 2 --memory 1024 --ipconfig0 "ip=$FARM_IP,gw=$FARM_GW" --nameserver "$NAMESERVER" \
			--sshkeys "$keys" --net0 "virtio,bridge=vmbr0,tag=$MGMT_TAG" --net1 "virtio,bridge=$BRIDGE,trunks=$TRUNKS" \
			--description "Flintwall network lab: the host farm (test/netlab). Trunk NIC on the lab bridge with no uplink, VLANs 2200-2206."
		echo "netlab: farm VM $FARM_VMID made"
	fi
	if api status "$BOX_VMID" >/dev/null 2>&1; then
		echo "netlab: VM $BOX_VMID exists"
	else
		set -- vmid="$BOX_VMID" name=flintwall-netlab-box pool=flintwall ostype=l26 bios=ovmf machine=q35 cores=2 memory=3072 cpu=host \
			scsihw=virtio-scsi-pci scsi0="$STORE:16" efidisk0="$STORE:1,efitype=4m,pre-enrolled-keys=0" serial0=socket vga=std \
			description="Flintwall network lab: the box (test/netlab). net0 management on VLAN 2200, net1-net6 the six test ports on VLANs 2201-2206, lab bridge with no uplink."
		for i in 0 1 2 3 4 5 6; do set -- "$@" "net$i=virtio,bridge=$BRIDGE,tag=$((2200 + i))"; done
		api call POST "/nodes/$NODE/qemu" "$@" >/dev/null
		echo "netlab: box VM $BOX_VMID made"
	fi
	api power "$FARM_VMID" start
}

setup() {
	wait_farm
	farm 'apk add -q dnsmasq socat cdrkit iproute2 tcpdump >/dev/null && mkdir -p /root/netlab &&
		{ [ -f /root/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N "" -f /root/.ssh/id_ed25519; } &&
		echo flintwall-netlab-farm >/etc/hostname && hostname flintwall-netlab-farm'
	# The packages can bring a newer linux-lts than the template booted, whose modules are then the only ones
	# on disk (no vlan, macvlan or veth): boot it
	if ! farm '[ -d /lib/modules/$(uname -r) ]'; then
		echo "netlab: rebooting the farm into its new kernel"
		farm reboot || true
		sleep 20
		wait_farm
	fi
	push
	farm 'sh /root/netlab/farm.sh up'
}

push() {
	tmp=$(wtmp)
	GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go -C "$REPO" build -o "$tmp/netlab-agent" ./test/netlab/agent
	farm 'mkdir -p /root/netlab/new'
	$SCP -q "$tmp/netlab-agent" "$HERE/farm.sh" "$HERE/udhcpc.script" "$HERE/hosts.conf" "$HERE/profiles.conf" "$HERE/matrix.conf" "$FARM:/root/netlab/new/"
	# Renamed into place, as a running agent's binary can't be overwritten; a running one keeps the old file
	# until it is restarted (netlab.sh stop and start)
	farm 'chmod +x /root/netlab/new/netlab-agent /root/netlab/new/udhcpc.script && mv -f /root/netlab/new/* /root/netlab/ && rmdir /root/netlab/new'
	rm -rf "$tmp"
}

install_box() {
	secrets
	wait_farm
	FWP=${FW_PLATFORM:-$REPO/test/os/.build/bin/fw-platform}
	[ -f "$FWP" ] || { echo "netlab: no $FWP: run test/os/run-all.sh binaries first, or set FW_PLATFORM"; exit 1; }
	$SCP -q "$FWP" "$FARM:/root/netlab/fw-platform"
	mac=$(api config "$BOX_VMID" | sed -n 's/^net0: virtio=\([0-9A-Fa-f:]*\),.*/\1/p' | tr 'A-F' 'a-f')
	pckey=$(cat "$HOME"/.ssh/id_ed25519.pub 2>/dev/null | head -1 || true)
	hash=$(printf '%s\n' "$ADMIN_PW" | farm 'chmod +x /root/netlab/fw-platform && /root/netlab/fw-platform hash-password')
	farm "rm -rf /root/netlab/answer && mkdir -p /root/netlab/answer/flintwall && cat >/root/netlab/answer/flintwall/answer.conf" <<EOF
answer-version=1
action=install
wipe=yes
on-success=poweroff
disks=/dev/sda
hostname=netlab-box
serial=ttyS0,115200n8
display=yes
primary=serial
mgmt-port=mac:$mac
mgmt-ipv4=$BOX/28
mgmt-ipv6=$BOX6/64
dns=198.51.100.153 2001:db8:f0::53
preload-modules=all
admin-ssh-key=$(farm cat /root/.ssh/id_ed25519.pub)
${pckey:+admin-ssh-key=$pckey}
admin-password-hash=$hash
EOF
	farm 'genisoimage -quiet -V FWANSWER -r -o /root/netlab/answer.iso /root/netlab/answer && rm -rf /root/netlab/answer'
	tmp=$(wtmp)
	$SCP -q "$FARM:/root/netlab/answer.iso" "$tmp/$ANSWER_ISO"
	api upload "$ISO_STORE" iso "$tmp/$ANSWER_ISO" "$ANSWER_ISO" >/dev/null
	rm -rf "$tmp"
	api power "$BOX_VMID" stop >/dev/null 2>&1 || true
	api set "$BOX_VMID" --ide2 "$ISO,media=cdrom" --ide3 "$ISO_STORE:iso/$ANSWER_ISO,media=cdrom"
	# On its own: set with the drives, Proxmox appends them to the old order (disk, then network boot first)
	api set "$BOX_VMID" --boot "order=ide2"
	api power "$BOX_VMID" start
	echo "netlab: installing (the installer powers the VM off when it's done)"
	wait_stopped "$BOX_VMID" 900 || { echo "netlab: the install did not finish in 900 s; see the box's serial console"; exit 1; }
	api set "$BOX_VMID" --delete ide2,ide3
	api set "$BOX_VMID" --boot c
	api power "$BOX_VMID" start
	farm 'rm -f /root/netlab/box_known_hosts'
	_t=0
	until boxcli "/system/identity print" >/dev/null 2>&1; do
		_t=$((_t + 5))
		[ "$_t" -lt 400 ] || { echo "netlab: the box's CLI didn't answer in 400 s"; exit 1; }
		sleep 5
	done
	echo "netlab: box installed, its CLI answers"
}

# The box's kernel names for net1..net6, by MAC, so the fixture renames the right ports.
kernel_ports() {
	list=$(boxcli "/interface print status" 2>/dev/null || true)
	out=
	for i in 1 2 3 4 5 6; do
		mac=$(api config "$BOX_VMID" | sed -n "s/^net$i: virtio=\([0-9A-Fa-f:]*\),.*/\1/p" | tr 'A-F' 'a-f')
		# columns: # NAME DEFAULT-NAME TYPE ...
		name=$(echo "$list" | grep -i " $mac " | awk '{print $3}' | head -1)
		[ -n "$name" ] || { echo "netlab: no port with MAC $mac (net$i) on the box" >&2; return 1; }
		out=${out:+$out,}$name
	done
	echo "$out"
}

configure() {
	secrets
	ports=${KERNEL_PORTS:-$(kernel_ports)}
	tmp=$(wtmp)
	FLINTWALL_NETLAB_OUT="$tmp/lines.txt" FLINTWALL_NETLAB_PORTS="$ports" \
		FLINTWALL_NETLAB_WEB_HOSTS="${FARM_IP%/*}" FLINTWALL_NETLAB_PW="$ALICE_PW,$BOB_PW,$CAROL_PW" \
		go -C "$REPO" test ./internal/testbox/netlabsmall -run TestWriteNetlabLines -count=1 >/dev/null
	echo "netlab: typing $(wc -l <"$tmp/lines.txt") lines into the box's CLI (ports $ports)"
	farm "ssh -o BatchMode=yes -o UserKnownHostsFile=/root/netlab/box_known_hosts admin@$BOX" <"$tmp/lines.txt" | grep -v -i password || true
	rm -rf "$tmp"
	boxcli "/history" | tail -3
}

case "${1:-}" in
create) create ;;
setup) setup ;;
push) push ;;
install-box) install_box ;;
configure) configure ;;
start) farm "sh /root/netlab/farm.sh start ${2:-1}" ;;
stop) farm 'sh /root/netlab/farm.sh stop' ;;
status) farm 'sh /root/netlab/farm.sh status' ;;
matrix) farm 'sh /root/netlab/farm.sh matrix' ;;
relay) farm "sh /root/netlab/farm.sh relay-up ${FARM_IP%/*}:8443 $BOX:443" && echo "netlab: the box's web interface is at https://${FARM_IP%/*}:8443/" ;;
cli) shift; if [ $# -gt 0 ]; then boxcli "$*"; else farm "ssh -o BatchMode=yes -o UserKnownHostsFile=/root/netlab/box_known_hosts admin@$BOX"; fi ;;
down)
	farm 'sh /root/netlab/farm.sh down' || true
	api power "$BOX_VMID" shutdown || api power "$BOX_VMID" stop
	api power "$FARM_VMID" shutdown || api power "$FARM_VMID" stop
	;;
up)
	api power "$BOX_VMID" start
	api power "$FARM_VMID" start
	wait_farm
	farm 'sh /root/netlab/farm.sh up'
	farm "sh /root/netlab/farm.sh relay-up ${FARM_IP%/*}:8443 $BOX:443"
	farm "sh /root/netlab/farm.sh start ${2:-1}"
	;;
destroy)
	for v in "$BOX_VMID" "$FARM_VMID"; do
		api status "$v" >/dev/null 2>&1 || continue
		api power "$v" stop >/dev/null 2>&1 || true
		api call DELETE "/nodes/$NODE/qemu/$v" purge=1 destroy-unreferenced-disks=1 >/dev/null
		echo "netlab: VM $v removed"
	done
	for f in flintwall-netlab.iso "$ANSWER_ISO"; do
		api call DELETE "/nodes/$NODE/storage/$ISO_STORE/content/$ISO_STORE:iso/$f" >/dev/null 2>&1 && echo "netlab: $f removed" || true
	done
	;;
*) sed -n '2,25p' "$0"; exit 2 ;;
esac

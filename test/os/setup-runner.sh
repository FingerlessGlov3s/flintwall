#!/bin/sh
# Prepares the runner VM for the pve-api backend (backend.sh): the machine the OS tests run on, in the
# Proxmox host's place. Run once, as root, from run-all.sh's setup stage, with the API reachable. An
# Alpine VM of the image's branch, with a NIC on each test network the box's NICs join.
#
# It gets the packages the tests run here, root's own key, which the box's answers carry as the
# host's did, and a bridge per test network, named as the host's are, with the NIC on that network as
# its port and the host's addresses on it. Which NIC is which comes from the runner's own config, by
# LAB_NETS's bridge and tag, and its hardware address. The bridges are made at every boot by local.d.
set -eu
WORK=${WORK:-/root/flintwall-m1}
[ -f "$WORK/lab.env" ] && . "$WORK/lab.env"
: "${RUNNER_VMID:?no RUNNER_VMID in $WORK/lab.env: run the sync stage of run-all.sh first}"
: "${LAB_NETS:?no LAB_NETS in $WORK/lab.env}"
export PVE_API_ENV=${PVE_API_ENV:-$WORK/pve-api.env} PVE_NODE

sed -i 's|^#\(.*/community\)$|\1|' /etc/apk/repositories
apk update -q
apk add -q --no-interactive python3 py3-websocket-client py3-pycryptodome tcpdump openssh-client openssh-keygen cdrkit bc \
	coreutils util-linux util-linux-misc blkid iproute2 zstd bash procps iputils sgdisk dosfstools mtools \
	curl nftables bird

# A cloud image's kernel can move on with these packages, which leaves the running one with no modules.
for mod in bridge veth nf_tables; do
	modprobe "$mod" 2>/dev/null || {
		echo "setup-runner: the running kernel, $(uname -r), has no $mod module: reboot into the one just installed, and run this again" >&2
		exit 1
	}
done

[ -s /root/.ssh/id_rsa ] || ssh-keygen -q -t rsa -b 3072 -N '' -C test-runner -f /root/.ssh/id_rsa

# The host's addresses on its bridges, as test/os/README.md has them for vmbr902.
addrs_of() {
	case $1 in
	vmbr90) echo "10.90.0.1/24" ;;
	vmbr902) echo "10.92.0.1/24 2001:db8:92::1/64" ;;
	esac
}

cfg=$(python3 "$WORK/pveapi.py" config "$RUNNER_VMID")
script=/etc/local.d/flintwall-bridges.start
{
	echo "#!/bin/sh"
	echo "# Made by test/os/setup-runner.sh: the test bridges, as the Proxmox host has them."
	for m in $LAB_NETS; do
		br=${m%%=*}
		to=${m#*=}
		want="bridge=${to%%.*}"
		case $to in *.*) want="$want,tag=${to#*.}" ;; esac
		mac=$(echo "$cfg" | grep -E "^net[0-9]+: " | grep -E ",$want(,|\$)" | sed -n 's/^net[0-9]*: [a-z0-9]*=\([0-9A-Fa-f:]*\),.*/\1/p' | head -1 | tr 'A-F' 'a-f')
		[ -n "$mac" ] || {
			echo "setup-runner: the runner has no NIC on $to for $br" >&2
			exit 1
		}
		# The runner's NIC on vmbr902 must let VLAN 7 through (test 63): trunks=7 on its port. Without it
		# the box's tagged frames are dropped by the bridge and the four option-26 lines fail, which looked like a
		# product fault until 2026-11-30.
		if [ "$br" = vmbr902 ]; then
			line=$(echo "$cfg" | grep -E "^net[0-9]+: " | grep -E ",$want(,|\$)" | head -1)
			if ! echo "$line" | grep -q 'trunks=7'; then
				slot=${line%%:*}
				python3 "$WORK/pveapi.py" set "$RUNNER_VMID" "--$slot" "$(echo "${line#*: }" | sed 's/$/,trunks=7/')"
			fi
		fi
		nic=
		for n in /sys/class/net/*; do
			[ "$(cat "$n/address")" = "$mac" ] && [ ! -e "$n/bridge" ] && nic=${n##*/}
		done
		[ -n "$nic" ] || {
			echo "setup-runner: no interface here has $mac, the NIC for $br" >&2
			exit 1
		}
		echo "ip link show $br >/dev/null 2>&1 || ip link add $br type bridge forward_delay 0 stp_state 0"
		echo "ip link set $nic master $br up"
		echo "ip link set $br up"
		for a in $(addrs_of "$br"); do
			case $a in
			*:*) echo "ip -6 addr replace $a dev $br nodad" ;;
			*) echo "ip addr replace $a dev $br" ;;
			esac
		done
	done
	# The host's NAT for the box's network, as test/lab/proxmox-vm.sh makes it: test 09's old system
	# installs a package through it. Only vmbr90 out to the runner's own uplink, and the replies:
	# nothing is forwarded between the test bridges, which the tests keep apart.
	up=$(ip route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)
	cat <<EOF
sysctl -qw net.ipv4.ip_forward=1
nft delete table ip flintwall_lab 2>/dev/null
nft -f - <<'NFT'
table ip flintwall_lab {
	chain lab_forward {
		type filter hook forward priority 0; policy drop;
		ct state established,related accept
		iifname "vmbr90" ip saddr 10.90.0.0/24 oifname "$up" accept
	}
	chain lab_postrouting {
		type nat hook postrouting priority 100;
		ip saddr 10.90.0.0/24 oifname "$up" masquerade
	}
}
NFT
EOF
} >"$script.new"
chmod 755 "$script.new"
mv "$script.new" "$script"
rc-update add local default >/dev/null 2>&1 || true
sh "$script"
cat "$script"
ip -br addr show type bridge

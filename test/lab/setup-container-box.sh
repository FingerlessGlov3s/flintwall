#!/usr/bin/env bash
# Turns a plain Alpine cloud-image test VM into the "container box" the M13 test request
# needs, the way setup-addon-box.sh does for M9: ZFS with a
# file-backed pool zroot and zroot/data, cgroup2 with controllers, the flintwall-ctr system user
# (uid 991, as the image's accounts have it, A-698), the tools the request uses, and the peers as
# network namespaces on veth pairs, with documentation addresses only:
#
#   wan  198.51.100.10/24  2001:db8:100::10/64  box end wan0 198.51.100.1, 2001:db8:100::1
#        the WAN host, and the test registry (registry.example.net, HTTPS on 443)
#   lan  203.0.113.10/25   2001:db8:2::10/64    box end lan0 203.0.113.1, 2001:db8:2::1
#        (203.0.113.128/25 is left for a second container network)
#        a LAN client, for forwarding through the box (T-CT-4)
#
#   VM=root@<test-vm> SSH=/c/Windows/System32/OpenSSH/ssh.exe bash test/lab/setup-container-box.sh
#
# Run it from Git Bash on the build machine. It is idempotent, and is to be run again after a reboot,
# which loses the pool's import, the cgroup mount and the namespaces. It does not install or run
# flintwalld, and touches no interface but the veths it makes.
#
# Variables: VM (required), SSH (default ssh), POOL_SIZE (default 12G), POOL_FILE
# (default /var/lib/zroot.img).
set -eu

: "${VM:?set VM=root@<test-vm>}"
SSH=${SSH:-ssh}
POOL_SIZE=${POOL_SIZE:-12G}
POOL_FILE=${POOL_FILE:-/var/lib/zroot.img}

{ echo "POOL_SIZE=$POOL_SIZE; POOL_FILE=$POOL_FILE"; cat <<'EOF'
say() { echo "== $*"; }

say packages
apk add --no-progress zfs zfs-lts nftables iproute2 util-linux-misc iputils iputils-arping tcpdump curl \
	openssl docker-registry cosign crane nmap-nping ndisc6 iperf3 bash jq >/dev/null

say zfs module
modprobe zfs

say pool zroot
if ! zpool list -H -o name zroot >/dev/null 2>&1; then
	[ -f "$POOL_FILE" ] || truncate -s "$POOL_SIZE" "$POOL_FILE"
	if zpool import -d "$(dirname "$POOL_FILE")" zroot >/dev/null 2>&1; then
		echo "imported zroot from $POOL_FILE"
	else
		zpool create -f -O mountpoint=none -O compression=lz4 -O atime=off zroot "$POOL_FILE"
	fi
fi
# zroot/data is the image's; zroot/data/container and below are the core's and the manager's.
zfs list -H zroot/data >/dev/null 2>&1 || zfs create -o mountpoint=none zroot/data
zfs mount -a 2>/dev/null || true

say cgroup2
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
for c in cpu memory pids io; do
	echo "+$c" >/sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || echo "note: could not enable $c at the root"
done

say users
# The image's accounts carry flintwall-ctr as 991 (A-698).
id flintwall-ctr >/dev/null 2>&1 || { addgroup -S -g 991 flintwall-ctr && adduser -S -D -H -u 991 -G flintwall-ctr -s /sbin/nologin flintwall-ctr; }
mkdir -p /usr/share/flintwall/keys/component /run/flintwall && chmod 755 /run/flintwall

say peers
ns() {
	n=$1 dev=$2 box4=$3 box6=$4 peer4=$5 peer6=$6
	# By its file: grep -w took another run's peer-wan for wan.
	[ -e "/run/netns/$n" ] || ip netns add "$n"
	if ! ip link show "$dev" >/dev/null 2>&1; then
		ip link add "$dev" type veth peer name "${n}p"
		ip link set "${n}p" netns "$n"
	fi
	ip addr replace "$box4" dev "$dev"; ip -6 addr replace "$box6" dev "$dev" nodad; ip link set "$dev" up
	ip -n "$n" link set lo up
	ip -n "$n" addr replace "$peer4" dev "${n}p"; ip -n "$n" -6 addr replace "$peer6" dev "${n}p" nodad
	ip -n "$n" link set "${n}p" up
	ip -n "$n" route replace default via "${box4%/*}"
	ip -n "$n" -6 route replace default via "${box6%/*}"
}
ns wan wan0 198.51.100.1/24 2001:db8:100::1/64 198.51.100.10/24 2001:db8:100::10/64
ns lan lan0 203.0.113.1/25 2001:db8:2::1/64 203.0.113.10/25 2001:db8:2::10/64
sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
grep -q registry.example.net /etc/hosts || printf '198.51.100.10 registry.example.net\n2001:db8:100::10 registry.example.net\n' >>/etc/hosts

say state
zfs list -o name,mountpoint,used,avail -r zroot
echo "cgroup.controllers:     $(cat /sys/fs/cgroup/cgroup.controllers)"
echo "cgroup.subtree_control: $(cat /sys/fs/cgroup/cgroup.subtree_control)"
echo "user.max_user_namespaces: $(cat /proc/sys/user/max_user_namespaces)"
id flintwall-ctr
ip -br addr show wan0; ip -br addr show lan0
for t in nft zfs registry cosign crane nping arping ndisc6 iperf3 tcpdump openssl jq; do command -v $t >/dev/null && echo "have $t" || echo "MISSING $t"; done
EOF
} | $SSH -o BatchMode=yes "$VM" sh -eu

#!/usr/bin/env bash
# Turns a plain Alpine cloud-image test VM into the "addon box" the M9 test request
# needs: ZFS with a pool zroot and a data dataset, cgroup2 with
# controllers, the flintwall-notify user, ping_group_range, and the tools the request uses.
#
#   VM=root@<test-vm> bash test/lab/setup-addon-box.sh
#
# Run it from Git Bash on the build machine. It is idempotent, and safe to run again after a reboot,
# which loses the pool's import, the cgroup mount and the sysctl (nothing here is made to persist).
# It never touches the network, and does not install or run flintwalld.
#
# Variables: VM (required), SSH (default ssh), POOL_SIZE (default 8G), POOL_FILE
# (default /var/lib/zroot.img).
set -eu

: "${VM:?set VM=root@<test-vm>}"
SSH=${SSH:-ssh}
POOL_SIZE=${POOL_SIZE:-8G}
POOL_FILE=${POOL_FILE:-/var/lib/zroot.img}

# The settings go in as the script's first line, not as arguments: Git Bash rewrites a leading
# /path in an argument into a Windows path.
{ echo "POOL_SIZE=$POOL_SIZE; POOL_FILE=$POOL_FILE"; cat <<'EOF'
say() { echo "== $*"; }

say packages
apk add --no-progress zfs zfs-lts socat conntrack-tools unbound nftables iproute2 util-linux-misc curl \
	iputils tcpdump bash wireguard-tools bind-tools >/dev/null 2>&1 || apk add --no-progress zfs zfs-lts socat conntrack-tools unbound nftables iproute2 curl iputils tcpdump bash wireguard-tools bind-tools
# busybox's setpriv has no --reuid, which the request uses to connect as an addon's uid.
setpriv --help 2>&1 | grep -q -- --reuid || apk add --no-progress setpriv >/dev/null 2>&1 || apk add --no-progress util-linux >/dev/null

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
# The datasets the addon host makes (zroot/data/addon-pkg, zroot/data/addon/<name>) are made by the
# core; data and the two parents are the image's. Mount points keep clear of /var/lib/flintwall/addon,
# which holds the core's own records (probe.json, uids.json).
zfs list -H zroot/data >/dev/null 2>&1 || zfs create -o mountpoint=none zroot/data
zfs list -H zroot/data/addon >/dev/null 2>&1 || zfs create -o mountpoint=/var/lib/flintwall/addon-data -o exec=off -o setuid=off -o devices=off zroot/data/addon
mkdir -p /var/lib/flintwall/addon-data /var/lib/flintwall/addon-pkg /var/lib/flintwall/upload/addon
zfs list -H zroot/data/addon-pkg >/dev/null 2>&1 || zfs create -o mountpoint=/var/lib/flintwall/addon-pkg -o setuid=off -o devices=off zroot/data/addon-pkg
zfs mount -a 2>/dev/null || true

say cgroup2
mountpoint -q /sys/fs/cgroup || mount -t cgroup2 none /sys/fs/cgroup
for c in cpu memory pids io; do
	echo "+$c" >/sys/fs/cgroup/cgroup.subtree_control 2>/dev/null || echo "note: could not enable $c at the root"
done
mkdir -p /sys/fs/cgroup/flintwall.addon
for c in cpu memory pids io; do
	echo "+$c" >/sys/fs/cgroup/flintwall.addon/cgroup.subtree_control 2>/dev/null || echo "note: could not enable $c under flintwall.addon"
done

say users and sysctl
id flintwall-notify >/dev/null 2>&1 || adduser -S -D -H -s /sbin/nologin flintwall-notify
mkdir -p /usr/libexec/flintwall /run/flintwall && chmod 755 /run/flintwall
sysctl -w net.ipv4.ping_group_range="2999 2999" >/dev/null

say state
zfs list -o name,mountpoint,used,avail -r zroot
echo "cgroup.controllers:     $(cat /sys/fs/cgroup/cgroup.controllers)"
echo "cgroup.subtree_control: $(cat /sys/fs/cgroup/cgroup.subtree_control)"
echo "flintwall.addon subtree: $(cat /sys/fs/cgroup/flintwall.addon/cgroup.subtree_control)"
echo "ping_group_range:       $(cat /proc/sys/net/ipv4/ping_group_range)"
id flintwall-notify
for t in socat conntrack unbound nft setpriv curl tcpdump bash wg dig; do command -v $t >/dev/null && echo "have $t" || echo "MISSING $t"; done
setpriv --help 2>&1 | grep -q -- --reuid && echo "setpriv has --reuid" || echo "MISSING setpriv --reuid (busybox's)"
EOF
} | $SSH -o BatchMode=yes "$VM" sh -eu

#!/bin/sh
# Prepares the physical test box and the far-end host for the bare-metal tests (A-2540). Run from the
# repository root on the dev machine, with the variables of test/lab/baremetal-env.sh and
#   BM_PEER=root@<far-end host>   BM_PEER_KEY, BM_PEER_KNOWN   (its key and its known_hosts file)
#   BM_NIC=eth5                   the box's NIC on the cable
# What it does, all of it undone by cleanup.sh:
#   - mounts a tmpfs on the box's /mnt (its root is read-only and /tmp is noexec) for the test binaries
#   - makes a throwaway key on the box, and authorizes it on the far end for peer.sh only
#   - installs iperf3 on the far end when it is missing (cleanup.sh leaves it: a package is not ours to remove)
#   - copies peer.sh to the far end, and takes the box's NIC up
set -eu
: "${BM_BOX:?}" "${BM_KEY:?}" "${BM_KNOWN:?}" "${BM_PEER:?}" "${BM_PEER_KEY:?}" "${BM_PEER_KNOWN:?}"
BM_NIC=${BM_NIC:-eth5}
SSH=ssh
[ -x /c/Windows/System32/OpenSSH/ssh.exe ] && SSH=/c/Windows/System32/OpenSSH/ssh.exe
box() { $SSH -i "$BM_KEY" -o BatchMode=yes -o UserKnownHostsFile="$BM_KNOWN" "$BM_BOX" "$@"; }
peer() { $SSH -i "$BM_PEER_KEY" -o BatchMode=yes -o UserKnownHostsFile="$BM_PEER_KNOWN" "$BM_PEER" "$@"; }
box 'mountpoint -q /mnt || mount -t tmpfs -o size=1800m,mode=755 tmpfs /mnt; mkdir -p /mnt/tmp /mnt/fw; rm -f /mnt/bmkey /mnt/bmkey.pub; ssh-keygen -q -t ed25519 -N "" -C fw-bm-temp -f /mnt/bmkey'
pub=$(box 'cat /mnt/bmkey.pub')
peer 'mkdir -p /root/fw-bm'
peer 'cat >/root/fw-bm/peer.sh && chmod +x /root/fw-bm/peer.sh' <"$(dirname "$0")/peer.sh"
# Any earlier throwaway key goes first; the new one may only run peer.sh.
peer "sed -i '/fw-bm-temp/d' /root/.ssh/authorized_keys; printf 'command=\"/root/fw-bm/peer.sh\",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding %s\n' '$pub' >>/root/.ssh/authorized_keys"
# Both ends of the throughput test's iperf3 run are namespaces on the far end, so only it needs the
# program (BM-FAREND-IPERF-1: a clean-up of the host once took it away). Installed only when missing, with
# RUNLEVEL=1 so the package starts no service and the host's other services are as they were. A host
# with neither apt-get nor apk says so here, and not in the test.
peer 'command -v iperf3 >/dev/null 2>&1 || {
	if command -v apt-get >/dev/null 2>&1; then RUNLEVEL=1 DEBIAN_FRONTEND=noninteractive apt-get install -y -q iperf3 >/dev/null
	elif command -v apk >/dev/null 2>&1; then apk add -q iperf3
	else echo "no apt-get or apk on the far end: install iperf3 by hand" >&2; false
	fi
}; command -v iperf3 >/dev/null'
box "modprobe -a 8021q bridge veth dummy 2>/dev/null; ip link set $BM_NIC up"
echo "box and far end are ready"

#!/usr/bin/env bash
# Makes a shard VM (9111-9114, for run-net-shards.sh) hold every fixture a full net run needs, so no
# test has to be rerun on another VM: what setup-addon-box.sh gives (the file-backed ZFS pool zroot,
# cgroup2, the notify user), and FRR with root in group frrvty, which the BGP, OSPF, MRT and filter
# tests need, and the tools the other tests look for.
#
#   VM=root@<shard> SSH=/c/Windows/System32/OpenSSH/ssh.exe bash test/lab/setup-shard-box.sh
#
# Run it from Git Bash on the build machine, once per shard. It is idempotent, and is to be run again
# after a reboot (the pool's import, the cgroup mount and the sysctl do not persist). It leaves
# /etc/iproute2 as the frr package makes it: TestIPPrintsNames reads what is in it first and wants
# the same afterwards, so it needs no empty directory. HA, container and peer tests do not run on a
# shard (run-net-shards.sh's EXCLUDE), so those VMs' extras are not made here.
#
# Variables: VM (required), SSH (default ssh), POOL_SIZE, POOL_FILE (see setup-addon-box.sh).
set -eu

: "${VM:?set VM=root@<shard>}"
SSH=${SSH:-ssh}
here=$(cd "$(dirname "$0")" && pwd)

VM=$VM SSH=$SSH bash "$here/setup-addon-box.sh"

$SSH -o BatchMode=yes "$VM" sh -eu <<'EOF'
say() { echo "== $*"; }

say packages
apk add --no-progress frr netcat-openbsd socat nmap-nping util-linux-misc setarch jq oath-toolkit-oathtool \
	strace ibmswtpm2 tpm2-tools tpm2-tss-tcti-mssim minio time perl >/dev/null

say frr group
getent group frrvty >/dev/null || { echo "MISSING group frrvty: the frr package should make it"; exit 1; }
id -nG root | tr ' ' '\n' | grep -qx frrvty || addgroup root frrvty

say iproute2
# An earlier run moved the package's file away to make TestIPPrintsNames pass: put it back.
if [ -f /root/frr-rt_protos.conf.moved ] && [ ! -e /etc/iproute2/rt_protos.d/frr.conf ]; then
	mkdir -p /etc/iproute2/rt_protos.d
	mv /root/frr-rt_protos.conf.moved /etc/iproute2/rt_protos.d/frr.conf
fi
ls -la /etc/iproute2 /etc/iproute2/rt_protos.d 2>&1 | head -12

say state
zpool list -H -o name,health zroot
for d in bgpd ospfd zebra; do [ -x /usr/lib/frr/$d ] && echo "have $d" || echo "MISSING $d"; done
echo "root groups: $(id -nG root)"
for t in vtysh socat nping jq oathtool strace minio tpm2_startup; do command -v $t >/dev/null && echo "have $t" || echo "MISSING $t"; done
EOF

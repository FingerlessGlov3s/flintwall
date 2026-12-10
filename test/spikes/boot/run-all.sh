#!/bin/sh
# The whole boot spike, from nothing, run from a dev machine. Takes about two hours, nearly all of it
# waiting for watchdogs. Everything happens in disposable VMs on a private bridge on the Proxmox host.
#
#   PVE_HOST=<proxmox address> sh run-all.sh
#
# Stages can be run by name: PVE_HOST=... sh run-all.sh build tests
#
#   vms     creates the box (VM 902) and the build machine (VM 912)
#   build   on the build machine: ZFSBootMenu, three images, the disk
#   disk    writes the disk to the box and takes the baseline snapshots (test 00)
#   tests   runs tests 02 to 10 in turn, on the Proxmox host
#   fetch   copies the logs back to evidence/
#   upstream  optional: repeats the core test on upstream's release EFI. Run "build disk" afterwards
set -eu

: "${PVE_HOST:?set PVE_HOST to the Proxmox host's address}"
HERE=$(cd "$(dirname "$0")" && pwd)
WORK=/root/flintwall-boot
BUILDER_ADDR=${BUILDER_ADDR:-10.90.0.22}
# SSH_BIN: on Windows, the system OpenSSH reaches the agent and Git Bash's ssh does not
SSH="${SSH_BIN:-ssh} -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
host() { $SSH "root@$PVE_HOST" "$@"; }
builder() { $SSH -o "ProxyJump=root@$PVE_HOST" "root@$BUILDER_ADDR" "$@"; }

sync_scripts() {
	tar -C "$HERE/.." -cf - boot | builder 'rm -rf /root/spike; mkdir -p /root/spike; tar -C /root/spike -xf -'
	tar -C "$HERE" -cf - host tests | host "mkdir -p $WORK; tar -C $WORK -xf -"
}

stage_vms() {
	tar -C "$HERE" -cf - host | host "mkdir -p $WORK; tar -C $WORK -xf -"
	host "cat ~/.ssh/authorized_keys ~/.ssh/*.pub >$WORK/pubkeys; PUBKEYS=$WORK/pubkeys sh $WORK/host/create-vms.sh"
	sleep 40
	sync_scripts
	host "cat $WORK/pubkeys" | builder 'cat >/root/keys'
	builder 'sh /root/spike/boot/builder/setup-builder.sh || { reboot; exit 0; }'
	sleep 40
	builder 'sh /root/spike/boot/builder/setup-builder.sh; apk add -q bash podman fuse-overlayfs; rc-service cgroups start'
}

stage_build() {
	sync_scripts
	# The VM has two watchdogs, an i6300esb and the q35 chipset's TCO timer. The blacklist keeps the
	# tests about one of them. 03e-itco.sh takes it back out.
	builder "cd /root/spike/boot/builder
		set -e
		ZBM_EXTRA=module_blacklist=iTCO_wdt sh make-zbm-own.sh
		VERSION=1.0.0 AUTHORIZED_KEYS=/root/keys sh build-rootfs.sh
		VERSION=1.1.0 AUTHORIZED_KEYS=/root/keys sh build-rootfs.sh
		VERSION=1.2.0 PRUNE=1 AUTHORIZED_KEYS=/root/keys sh build-rootfs.sh
		VERSION=1.1.0 sh make-update.sh
		VERSION=1.2.0 sh make-update.sh
		VERSION=1.0.0 ZBM_EFI=/root/out/zbm-own.efi sh make-disk.sh"
}

stage_disk() {
	sync_scripts
	host "cd $WORK; for s in base2 base; do qm delsnapshot 902 \$s >/dev/null 2>&1 || true; done
		sh host/write-disk.sh; sh tests/00-baseline.sh | tee evidence-00-baseline.log"
}

stage_tests() {
	sync_scripts
	for t in 02-trial-boot 03-watchdog 03b-driver-load 03e-itco 05-readonly 07-failures 08-modules 09-mirror 10-extras 10b-menu; do
		host "cd $WORK; sh tests/$t.sh 2>&1 | tee evidence-$t.log" || true
	done
}

stage_fetch() {
	mkdir -p "$HERE/evidence/tests" "$HERE/evidence/serial"
	host "cd $WORK/evidence && tar -cf - ." | tar -C "$HERE/evidence/serial" -xf -
	host "cd $WORK && tar -cf - evidence-*.log" | tar -C "$HERE/evidence/tests" -xf -
	mv "$HERE"/evidence/serial/display-*.png "$HERE/evidence/" 2>/dev/null || true
}

stage_upstream() {
	sync_scripts
	builder "cd /root/spike/boot/builder
		set -e
		sh make-zbm-upstream.sh
		VERSION=1.0.0 AUTHORIZED_KEYS=/root/keys sh build-rootfs.sh
		VERSION=1.1.0 AUTHORIZED_KEYS=/root/keys sh build-rootfs.sh
		VERSION=1.1.0 sh make-update.sh
		VERSION=1.0.0 ZBM_EFI=/root/out/zbm-upstream.efi sh make-disk.sh"
	host "cd $WORK; for s in base2 base; do qm delsnapshot 902 \$s >/dev/null 2>&1 || true; done
		sh host/write-disk.sh; sh tests/00-baseline.sh >evidence-00-upstream.log
		sh tests/03f-upstream.sh | tee evidence-03f-upstream.log"
}

[ $# -gt 0 ] || set -- vms build disk tests fetch
for stage in "$@"; do
	"stage_$stage"
done

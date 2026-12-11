#!/bin/sh
# Runs the Go test suite as root inside a real Alpine VM, booted with KVM, on the kernel the image
# ships (linux-lts of the Alpine branch image/platform.conf names). CI's ci-vm workflow runs it on a
# hosted runner; a contributor with QEMU and KVM on Linux can run the same thing:
#
#   sh test/ci/vm-test.sh            prepare the VM's disk if it isn't already, then run the tests
#   sh test/ci/vm-test.sh prepare    only build the VM's root file system (needs root: uses sudo)
#   sh test/ci/vm-test.sh run        only boot it and run the tests
#   sh test/ci/vm-test.sh key        print the cache key of the root file system
#
# Needs: qemu-system-x86_64 with a usable /dev/kvm (it stops rather than emulate: the point is the
# real kernel at real speed), sudo (to unpack Alpine and make the disk), curl, zstd, tar, mkfs.ext4
# (e2fsprogs 1.43 or newer, for -d) and sha256sum. The VM reaches the network through QEMU's user
# networking, for Alpine's packages and Go's toolchain and modules.
#
# What it does: downloads Alpine's mini root file system for the image's branch, checked against the
# SHA-256 Alpine publishes for it; in a chroot, installs every package image/packages.txt asks for,
# with BIRD, keepalived and libnetfilter_conntrack built from source with the image's patches by
# image/build/build-ours.sh, plus the test tools in test/ci/vm-packages.txt (test/ci/vm-prepare.sh).
# That tree is kept as WORK/vm/rootfs.tar.zst with its kernel and initramfs beside it, and reused while
# the key is the same. A run makes an ext4 disk from it, boots it with the kernel given to QEMU
# directly, and shares a directory over 9p holding the checkout as a tar; the VM runs
# test/ci/vm-guest-run.sh from that copy, as root, with FLINTWALL_TEST_PRIVILEGED=1, streams the
# output to the serial console (this terminal), writes its results to the share and powers off.
#
# Results go to OUT (default WORK/out): rc (go test's exit code), go-test.json, go-test.log,
# summary.txt, dmesg.txt. The script exits with go test's code, or 3 if the VM gave no result.
#
# Variables:
#   WORK          where everything is kept (default ${XDG_CACHE_HOME:-~/.cache}/flintwall-ci-vm)
#   OUT           where the results go (default WORK/out)
#   MIRROR        Alpine mirror (default https://dl-cdn.alpinelinux.org/alpine)
#   VM_CPUS       CPUs for the VM (default all of this machine's)
#   VM_MEM_MB     memory for the VM (default three quarters of this machine's)
#   VM_DISK_GB    the VM's disk, sparse (default 40)
#   VM_TIMEOUT    minutes before the VM is stopped, whatever it is doing (default 55)
#   VM_IDLE_MINUTES  stop the VM when it has written nothing to its console for this long (default 0: never)
#   GO_TEST_ARGS  what go test is given after -json (default: -count=1 -timeout 40m ./...)
#   VM_ROLE       "test" (default): the VM that runs the Go tests; "build": an image builder, with what
#                 image/build/setup-builder.sh installs, which runs GUEST (below) instead of the tests
#   GUEST         the script, relative to the checkout, that the VM runs (default test/ci/vm-guest-run.sh;
#                 the build role's is test/ci/vm-build-guest.sh)
#   GUEST_ENV     lines of VAR='value' the guest script reads from /mnt/ci/env, beside the above
#   GOCACHE_TAR   a tar.zst of Go's module and build caches to start from, and where the VM's are saved
#                 after the run when SAVE_GOCACHE=1 (default WORK/gocache.tar.zst)
set -eu

REPO=$(cd "$(dirname "$0")/../.." && pwd)
WORK=${WORK:-${XDG_CACHE_HOME:-$HOME/.cache}/flintwall-ci-vm}
OUT=${OUT:-$WORK/out}
MIRROR=${MIRROR:-https://dl-cdn.alpinelinux.org/alpine}
VMDIR=$WORK/vm
GOCACHE_TAR=${GOCACHE_TAR:-$WORK/gocache.tar.zst}
BRANCH=$(sed -n 's/^ALPINE_BRANCH=//p' "$REPO/image/platform.conf")
ARCH=x86_64
VM_ROLE=${VM_ROLE:-test}

die() {
	echo "vm-test: $*" >&2
	exit 1
}
say() { echo "== $(date -u +%H:%M:%S) $*"; }

[ -n "$BRANCH" ] || die "image/platform.conf names no ALPINE_BRANCH"
SUDO=""
[ "$(id -u)" = 0 ] || SUDO=sudo

# The minirootfs Alpine currently publishes for the branch: "<file> <sha256>", from its release list.
minirootfs() {
	curl -fsSL --retry 3 "$MIRROR/$BRANCH/releases/$ARCH/latest-releases.yaml" |
		awk '/^-/ { fl = ""; f = ""; s = "" }
			/^  flavor:/ { fl = $2 } /^  file:/ { f = $2 } /^  sha256:/ { s = $2 }
			fl == "alpine-minirootfs" && f != "" && s != "" { print f, s; exit }'
}

# The cache key: the branch, the minirootfs release, the ISO week (so Alpine's package updates,
# the kernel's among them, are taken up at least weekly), and everything the root file system is
# made from. The guest's run script isn't in it: it comes from the checkout at each run.
key() {
	mr=$(minirootfs) || die "can't read Alpine's release list for $BRANCH"
	[ -n "$mr" ] || die "Alpine's release list for $BRANCH has no minirootfs"
	h=$(
		cd "$REPO"
		{
			echo "$VM_ROLE"
			[ "$VM_ROLE" != build ] || cat image/build/setup-builder.sh
			cat test/ci/vm-prepare.sh test/ci/wget-shim.sh test/ci/vm-packages.txt image/packages.txt image/packages.lock \
				image/build/build-ours.sh image/build/build-bird.sh image/build/build-keepalived.sh \
				image/build/build-libnfct.sh image/build/supply-lib.sh image/build/supply.pins \
				image/overlay/etc/sysctl.d/* image/overlay/etc/modprobe.d/*
			find image/patches -type f | LC_ALL=C sort | xargs cat
		} | sha256sum | cut -c1-16
	)
	echo "alpine-$BRANCH-${mr%% *}-$(date -u +%G-W%V)-$h" | sed 's/alpine-minirootfs-//; s/-x86_64.tar.gz//'
}

prepare() {
	command -v zstd >/dev/null || die "needs zstd"
	k=$(key)
	if [ -f "$VMDIR/key" ] && [ "$(cat "$VMDIR/key")" = "$k" ] && [ -f "$VMDIR/rootfs.tar.zst" ]; then
		say "the root file system for $k is ready"
		return 0
	fi
	mkdir -p "$WORK/dl" "$VMDIR"
	set -- $(minirootfs)
	file=$1 sum=$2
	say "Alpine $BRANCH: $file"
	[ -f "$WORK/dl/$file" ] || curl -fsSL --retry 3 -o "$WORK/dl/$file.part" "$MIRROR/$BRANCH/releases/$ARCH/$file"
	[ -f "$WORK/dl/$file" ] || mv "$WORK/dl/$file.part" "$WORK/dl/$file"
	got=$(sha256sum "$WORK/dl/$file" | cut -d' ' -f1)
	[ "$got" = "$sum" ] || {
		rm -f "$WORK/dl/$file"
		die "$file is $got, not the $sum Alpine publishes: refusing it"
	}
	echo "checked: $file $sum"
	# Root from here: the tree has root-owned files, and the chroot needs /dev and /proc.
	$SUDO env REPO="$REPO" WORK="$WORK" VMDIR="$VMDIR" MIRROR="$MIRROR" BRANCH="$BRANCH" FILE="$WORK/dl/$file" KEY="$k" VM_ROLE="$VM_ROLE" \
		OWNER="$(id -u):$(id -g)" sh "$REPO/test/ci/vm-test.sh" prepare-as-root
}

# The part of prepare that runs as root.
prepare_as_root() {
	. "$REPO/image/build/mount-lib.sh"
	R=$WORK/prep/rootfs
	fw_clear_tree "$R" || exit 1
	mkdir -p "$R"
	trap 'fw_clear_tree "$R" >/dev/null 2>&1 || echo "vm-test: $R still has mounts: unmount them before deleting it" >&2' EXIT
	tar -xzf "$FILE" -C "$R"
	cat /etc/resolv.conf >"$R/etc/resolv.conf"
	mkdir -p "$R/tmp/fwsrc"
	# Only what the build reads: the image's sources and this directory.
	tar -C "$REPO" -cf - image test/ci | tar -C "$R/tmp/fwsrc" -xf -
	mount --rbind /dev "$R/dev"
	mount --make-rslave "$R/dev"
	mount -t proc proc "$R/proc"
	mount -t sysfs sysfs "$R/sys"
	say "installing and building in the chroot"
	chroot "$R" /bin/sh /tmp/fwsrc/test/ci/vm-prepare.sh /tmp/fwsrc "$MIRROR" "$BRANCH" "$VM_ROLE"
	for m in $(fw_mounts_under "$R"); do umount "$m"; done
	[ -z "$(fw_mounts_under "$R")" ] || die "something is still mounted under $R"
	rm -rf "$R/tmp/fwsrc"
	mkdir -p "$VMDIR"
	rm -f "$VMDIR/key"
	cp "$R/boot/vmlinuz-lts" "$R/boot/initramfs-lts" "$VMDIR/"
	say "packing the root file system"
	tar --numeric-owner --xattrs --acls -C "$R" -cf - . | zstd -q -T0 -10 -o "$VMDIR/rootfs.tar.zst.part" -f
	mv "$VMDIR/rootfs.tar.zst.part" "$VMDIR/rootfs.tar.zst"
	echo "$KEY" >"$VMDIR/key"
	chown -R "$OWNER" "$VMDIR"
	fw_clear_tree "$R"
	trap - EXIT
	ls -l "$VMDIR"
}

# Makes the VM's disk from the packed tree. Root, as the tree's files keep their owners.
mkdisk_as_root() {
	T=$WORK/run/tree
	rm -rf "$T"
	mkdir -p "$T"
	zstd -q -dc "$VMDIR/rootfs.tar.zst" | tar --numeric-owner --xattrs --acls -C "$T" -xf -
	rm -f "$DISK"
	truncate -s "${VM_DISK_GB:-40}G" "$DISK"
	mkfs.ext4 -q -F -L flintwall-ci -d "$T" "$DISK"
	rm -rf "$T"
	chown "$OWNER" "$DISK"
}

run() {
	[ -f "$VMDIR/rootfs.tar.zst" ] && [ -f "$VMDIR/vmlinuz-lts" ] && [ -f "$VMDIR/initramfs-lts" ] ||
		die "no prepared root file system in $VMDIR: run 'sh test/ci/vm-test.sh prepare' first"
	command -v qemu-system-x86_64 >/dev/null || die "needs qemu-system-x86_64"
	# KVM or nothing: never QEMU's emulation, which would be far too slow and not what's claimed.
	[ -c /dev/kvm ] || die "/dev/kvm isn't there: this machine can't run the VM with KVM"
	[ -r /dev/kvm ] && [ -w /dev/kvm ] || die "/dev/kvm isn't usable by $(id -un): $(ls -l /dev/kvm)"
	cpus=${VM_CPUS:-$(nproc)}
	mem=${VM_MEM_MB:-$(awk '/^MemTotal:/ { print int($2 / 1024 * 3 / 4) }' /proc/meminfo)}
	mkdir -p "$WORK/run"
	DISK=$WORK/run/disk.img
	say "making the disk ($(cat "$VMDIR/key"))"
	$SUDO env REPO="$REPO" WORK="$WORK" VMDIR="$VMDIR" DISK="$DISK" VM_DISK_GB="${VM_DISK_GB:-40}" OWNER="$(id -u):$(id -g)" \
		sh "$REPO/test/ci/vm-test.sh" mkdisk-as-root
	SHARE=$WORK/run/share
	rm -rf "$SHARE"
	mkdir -p "$SHARE/in" "$SHARE/out"
	say "packing the checkout"
	# The working tree as it is, with .git (test/repo uses git), less what's big and built locally.
	tar -C "$REPO" --exclude=./ui/node_modules --exclude=./rust/target --exclude=./site/public -cf "$SHARE/src.tar" .
	[ ! -f "$GOCACHE_TAR" ] || ln "$GOCACHE_TAR" "$SHARE/in/gocache.tar.zst" 2>/dev/null || cp "$GOCACHE_TAR" "$SHARE/in/gocache.tar.zst"
	{
		printf "GO_TEST_ARGS='%s'\n" "${GO_TEST_ARGS:--count=1 -timeout 40m ./...}"
		printf "SAVE_GOCACHE='%s'\n" "${SAVE_GOCACHE:-0}"
		printf "GUEST='%s'\n" "${GUEST:-test/ci/vm-guest-run.sh}"
		[ -z "${GUEST_ENV:-}" ] || printf '%s\n' "$GUEST_ENV"
	} >"$SHARE/env"
	say "booting: $cpus CPUs, $mem MiB, KVM, kernel $(file -b "$VMDIR/vmlinuz-lts" 2>/dev/null | sed -n 's/.*version \([^ ]*\).*/\1/p')"
	start=$(date +%s)
	set +e
	# -no-reboot and panic=10: a panic or a reboot ends QEMU rather than looping. The timeout stops
	# a VM that hangs; the guest's own go test -timeout should come first.
	vm() {
		timeout -k 30 "$((${VM_TIMEOUT:-55} * 60))" qemu-system-x86_64 \
			-machine q35,accel=kvm -cpu host -smp "$cpus" -m "$mem" \
			-kernel "$VMDIR/vmlinuz-lts" -initrd "$VMDIR/initramfs-lts" \
			-append "root=/dev/vda rootfstype=ext4 modules=virtio_pci,virtio_blk,ext4 console=ttyS0,115200 loglevel=3 panic=10" \
			-drive "file=$DISK,if=virtio,format=raw,cache=unsafe,discard=unmap" \
			-fsdev "local,id=ci,path=$SHARE,security_model=none" -device virtio-9p-pci,fsdev=ci,mount_tag=ci \
			-netdev user,id=n0,ipv4=on,ipv6=on -device virtio-net-pci,netdev=n0 \
			-display none -serial "$1" -monitor none -no-reboot </dev/null
	}
	if [ "${VM_IDLE_MINUTES:-0}" -gt 0 ]; then
		# A watchdog: the console goes to a file that is shown as it grows, and a VM that writes nothing
		# for VM_IDLE_MINUTES is stopped, so a guest that stalls fails the job in minutes, not at VM_TIMEOUT.
		con=$WORK/run/console.log
		: >"$con"
		vm "file:$con" &
		qpid=$!
		tail -n +1 -f "$con" &
		tpid=$!
		while kill -0 "$qpid" 2>/dev/null; do
			sleep 10
			idle=$(($(date +%s) - $(stat -c %Y "$con")))
			if [ "$idle" -gt $((VM_IDLE_MINUTES * 60)) ]; then
				echo "vm-test: the VM wrote nothing for $VM_IDLE_MINUTES minutes: stopping it" >&2
				kill -TERM "$qpid" 2>/dev/null
				break
			fi
		done
		wait "$qpid"
		qrc=$?
		sleep 2
		kill "$tpid" 2>/dev/null
	else
		vm stdio
		qrc=$?
	fi
	set -e
	say "the VM ran for $(($(date +%s) - start)) s (QEMU exit $qrc)"
	# What the VM's disk took of this machine's, at its most (blocks the guest freed stay unless it trimmed).
	say "the VM's disk: $(du -k "$DISK" | cut -f1) KiB allocated on this machine of $(du -k --apparent-size "$DISK" | cut -f1) KiB"
	rm -f "$DISK"
	mkdir -p "$OUT"
	cp -r "$SHARE/out/." "$OUT/" 2>/dev/null || true
	rm -f "$OUT/gocache.tar.zst"
	if [ "${SAVE_GOCACHE:-0}" = 1 ] && [ -s "$SHARE/out/gocache.tar.zst" ]; then
		mv "$SHARE/out/gocache.tar.zst" "$GOCACHE_TAR"
		echo "Go's caches saved to $GOCACHE_TAR ($(du -h "$GOCACHE_TAR" | cut -f1))"
	fi
	rm -rf "$SHARE"
	[ "$qrc" != 124 ] && [ "$qrc" != 137 ] || echo "vm-test: the VM was stopped after ${VM_TIMEOUT:-55} minutes" >&2
	if [ ! -s "$OUT/rc" ]; then
		echo "vm-test: the VM ended without a result (no rc in $OUT): see its console above" >&2
		exit 3
	fi
	rc=$(cat "$OUT/rc")
	[ -f "$OUT/summary.txt" ] && cat "$OUT/summary.txt"
	if [ -n "${GITHUB_STEP_SUMMARY:-}" ] && [ -f "$OUT/summary.txt" ]; then
		{
			echo '### Go tests in the Alpine VM'
			echo '```'
			head -c 60000 "$OUT/summary.txt"
			echo '```'
		} >>"$GITHUB_STEP_SUMMARY"
	fi
	echo "vm-test: go test exited $rc; results in $OUT"
	exit "$rc"
}

case ${1:-all} in
key) key ;;
prepare) prepare ;;
prepare-as-root) prepare_as_root ;;
mkdisk-as-root) mkdisk_as_root ;;
run) run ;;
all)
	prepare
	run
	;;
*) die "unknown command '$1': key, prepare, run, or nothing for both" ;;
esac

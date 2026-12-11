#!/bin/sh
# Runs inside the builder VM (test/ci/vm-test.sh with VM_ROLE=build), as root, from the copy of the
# checkout in /root/src, and builds the image the way test/os/run-all.sh's build stage does: our own
# packages (build-ours.sh), the docs site, the root file system, ZFSBootMenu, the installer media and a
# release file, then writes what each stage took, the disk it used and the SHA-256 of every output to
# the share, /mnt/ci/out:
#
#   rc            0 if every stage passed, else 1 (the stage that failed is said on the console and in stages.tsv)
#   stages.tsv    stage, seconds, exit code, disk used (KiB) when it ended
#   disk.txt      the disk's size, and the most of it that was used at any time (sampled every 5 s)
#   hashes.txt    "<sha256>  <name>" for each output: what test/ci/relbuild-compare.sh compares
#   ours-apks.txt the hashes of our own .apk files, beside hashes.txt and not in it: abuild makes a fresh
#                 signing key on each builder, so they differ between builds, and what they install doesn't
#   docs-files.txt the docs site's files one by one, to say which of them differ when the root file system's tar does
#   builder.txt   what the builder is: kernel, ZFS kernel module or not, packages
#   build.log     the console
#   artifacts/    the outputs themselves, only with COPY_OUTPUTS=1
#
# From /mnt/ci/env: VERSION, SOURCE_DATE_EPOCH, GIT_COMMIT, COPY_OUTPUTS. The Go and Rust programs, and
# a throwaway release key, are in the checkout's relbuild-bin and relbuild-key (the workflow puts them
# there). The build is from the checkout's lockfile and manifest exactly as committed: nothing here can
# resolve a new one (UPDATE_MANIFEST, ALLOW_NEWER and BUILD_BRANCH are unset), so a lockfile that has drifted
# from Alpine's mirror stops the root file system's stage, and with it the build. Nothing made here is a
# release: the .fwi is signed by a key that isn't in the image's trust list.
#
# test/image/build-guest-test.sh runs it on a made-up tree: GUEST_ROOT and GUEST_SHARE move its directories, and
# GUEST_TEST=1 lets a user other than root run it.
set -u
ROOT=${GUEST_ROOT:-/root}
CI=${GUEST_SHARE:-/mnt/ci}
OUT=$CI/out
SRC=$ROOT/src
B=$ROOT/build
export HOME=$ROOT PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:"${PATH:-}"
VERSION=0.1.0
SOURCE_DATE_EPOCH=
GIT_COMMIT=
COPY_OUTPUTS=0
# shellcheck disable=SC1091
[ -f "$CI/env" ] && . "$CI/env"
unset UPDATE_MANIFEST ALLOW_NEWER BUILD_BRANCH
# Where the signature blocks of an update file end: its header, then the signature slots, then the key chain
# (internal/update/release: HeaderSize 16 + SlotCount 4 * SlotSize 512, a Go test of the repository holds both).
FWI_HEADER=16
FWI_KEYCHAIN_OFFSET=2064
mkdir -p "$OUT"
: >"$OUT/stages.tsv"

say() { echo "== $(date -u +%H:%M:%S) $*"; }
used_kb() { df -k / | awk 'NR == 2 { print $3 }'; }

main() {
	[ "$(id -u)" = 0 ] || [ -n "${GUEST_TEST:-}" ] || return 90
	[ -n "$SOURCE_DATE_EPOCH" ] && [ -n "$GIT_COMMIT" ] || {
		echo "vm-build-guest: SOURCE_DATE_EPOCH and GIT_COMMIT must come from the env file" >&2
		return 91
	}
	# Disk use, sampled while everything runs.
	# Its output goes nowhere: it is started inside main, whose output is a pipe to tee, and a background
	# process holding that pipe open kept tee, and so the VM, from ending after a failed stage (the first
	# run of build-image sat for two hours after build-rootfs.sh failed).
	(while :; do
		echo "$(date +%s) $(used_kb)" >>"$ROOT/df.log"
		sleep 5
	done) >/dev/null 2>&1 &
	echo $! >"$ROOT/sampler.pid"

	{
		echo "kernel: $(uname -r)"
		echo "alpine: $(cat /etc/alpine-release)"
		echo "cpus: $(nproc), memory MiB: $(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)"
		echo "zfs kernel module loaded: $(lsmod | awk '$1 == "zfs"' | wc -l) (0 means no)"
		echo "zfs module files on the builder: $(find /lib/modules -name 'zfs.ko*' | wc -l)"
		echo "zfs packages:"
		apk info -v 2>/dev/null | grep -E '^(zfs|zfs-lts|zfs-libs|zfs-scripts)-[0-9]' | sed 's/^/  /'
		echo "loop devices usable: $(ls /dev/loop* 2>/dev/null | wc -l) nodes; modprobe loop: $(modprobe loop 2>&1 && echo ok)"
		echo "builder packages:"
		apk info -v 2>/dev/null | sort | sed 's/^/  /'
	} >"$OUT/builder.txt" 2>&1
	df -k / | sed 's/^/df: /'
	free -m

	rm -rf "$B"
	mkdir -p "$B/out" "$B/bin" || return 92
	n=0
	stage() {
		name=$1
		shift
		n=$((n + 1))
		say "stage $n: $name"
		t0=$(date +%s)
		# Each stage's function returns at its first failure itself, with "|| return": set -e does not hold in
		# a function called from a list with ||, as this one is, and a failed build-ours.sh once read as a pass
		# (run 48674721031: its BIRD fetch failed, the stage said exit 0, and the next stage found no packages).
		(
			"$@"
		)
		rc=$?
		t1=$(date +%s)
		printf '%s\t%s\t%s\t%s\n' "$name" "$((t1 - t0))" "$rc" "$(used_kb)" >>"$OUT/stages.tsv"
		say "stage $name: exit $rc after $((t1 - t0)) s, disk used $(used_kb) KiB"
		[ "$rc" = 0 ] || return "$n"
	}

	sync_tree() {
		# What run-all.sh's sync stage copies: the image, the docs site, and the core's sources, which
		# check-helpers.sh reads (A-1700); and the programs, as the workflow built them. The lockfile and
		# manifest are the checkout's, as committed.
		cp -a "$SRC/image" "$SRC/site" "$B/" || return 1
		rm -rf "$B/site/public"
		mkdir -p "$B/cmd" || return 1
		cp -a "$SRC/cmd/flintwalld" "$B/cmd/" || return 1
		cp -a "$SRC/internal" "$B/" || return 1
		cp -a "$SRC/relbuild-bin/." "$B/bin/" || return 1
		echo "$GIT_COMMIT" >"$B/commit" || return 1
	}
	buildenv() {
		export VERSION SOURCE_DATE_EPOCH GIT_COMMIT BIN="$B/bin" OUT="$B/out"
		export UPDATE_MANIFEST=0
		OURS=$(cat "$B/ours.list" 2>/dev/null)
		export OURS
		[ ! -d "$B/out/docs-$VERSION" ] || export DOCS="$B/out/docs-$VERSION"
		cd "$B" || return 1
	}
	ours() {
		buildenv || return 1
		sh image/build/build-ours.sh "$B/ours" >"$B/ours.list" || return 1
		cat "$B/ours.list" || return 1
	}
	docs() {
		buildenv || return 1
		sh image/build/build-docs.sh || return 1
	}
	rootfs() {
		buildenv || return 1
		sh image/build/build-rootfs.sh || return 1
		# build-rootfs.sh stops on a lockfile or manifest that differs from what it built from. This says the
		# same again from the files, so that a build can never pass with other packages than the commit's.
		cmp "$B/out/rootfs-$VERSION.lock" "$SRC/image/packages.lock" || {
			echo "vm-build-guest: the packages the root file system got are not the commit's image/packages.lock" >&2
			return 1
		}
		cmp "$B/out/rootfs-$VERSION.packages" "$SRC/image/packages.manifest" || {
			echo "vm-build-guest: the package list the root file system got is not the commit's image/packages.manifest" >&2
			return 1
		}
	}
	zbm() {
		buildenv || return 1
		sh image/build/make-zbm.sh || return 1
	}
	installer() {
		buildenv || return 1
		sh image/build/make-installer.sh || return 1
	}
	release() {
		buildenv || return 1
		key=$B/release.key
		cp "$SRC/relbuild-key/release.key" "$key" || return 1
		chmod 600 "$key" || return 1
		ALLOW_EMPTY_TRUST=1 RELEASE_KEY=$key FW_RELEASE="$B/bin/fw-release" sh image/build/make-release.sh || return 1
		rm -f "$key"
	}

	trap 'echo "vm-build-guest: stopped by a signal" >&2' TERM
	stage sync sync_tree || return $?
	stage ours ours || return $?
	stage docs docs || return $?
	stage rootfs rootfs || return $?
	stage zbm zbm || return $?
	stage installer installer || return $?
	stage release release || return $?
	echo ok >"$ROOT/main.ok"
}

hashes() {
	(
		cd "$B" || exit 0
		for f in out/zfsbootmenu.efi out/rootfs-$VERSION.tar out/rootfs-$VERSION.zfs-modules.tar out/rootfs-$VERSION.packages out/rootfs-$VERSION.lock \
			out/flintwall-$VERSION-installer.efi out/flintwall-$VERSION.iso out/flintwall-$VERSION-usb.img \
			out/flintwall-$VERSION-x86_64.fwi bin/*; do
			if [ -f "$f" ]; then sha256sum "$f"; else echo "missing: $f" >&2; fi
		done
		# The update file without its signature blocks, for the comparison to tell a signature that varied from
		# a build that did.
		f=out/flintwall-$VERSION-x86_64.fwi
		if [ -f "$f" ]; then
			printf '%s  %s.unsigned\n' "$({
				head -c "$FWI_HEADER" "$f"
				tail -c +$((FWI_KEYCHAIN_OFFSET + 1)) "$f"
			} | sha256sum | cut -d' ' -f1)" "$f"
		fi
	) >"$OUT/hashes.txt" 2>"$OUT/hashes-missing.txt"
	# Beside them, not in them: our own packages are signed with a key abuild makes afresh on each builder,
	# so their files differ between builds while what they install is the same, and the docs site's files,
	# one by one, say which of them differ when the root file system's tar does.
	(
		cd "$B" || exit 0
		find ours -name '*.apk' 2>/dev/null | LC_ALL=C sort | while read -r f; do sha256sum "$f"; done
	) >"$OUT/ours-apks.txt" 2>&1
	(
		cd "$B/out/docs-$VERSION" 2>/dev/null && find . -type f | LC_ALL=C sort | xargs sha256sum
	) >"$OUT/docs-files.txt" 2>&1
	if [ -s "$OUT/hashes-missing.txt" ]; then cat "$OUT/hashes-missing.txt"; fi
}

rm -f "$ROOT/main.ok" "$ROOT/df.log"
main 2>&1 | tee "$OUT/build.log"
rc=1
[ ! -f "$ROOT/main.ok" ] || rc=0
kill "$(cat "$ROOT/sampler.pid" 2>/dev/null)" 2>/dev/null
hashes
# The most disk used at any time, and the disk's size.
{
	echo "size KiB: $(df -k / | awk 'NR == 2 { print $2 }')"
	echo "used at the end KiB: $(used_kb)"
	echo "peak used KiB: $(awk '{ if ($2 > m) m = $2 } END { print m + 0 }' "$ROOT/df.log" 2>/dev/null)"
} >"$OUT/disk.txt"
{
	echo "stage, seconds, exit code, KiB used when it ended:"
	cat "$OUT/stages.tsv" "$OUT/disk.txt"
} | tee "$OUT/summary.txt"
if [ "$COPY_OUTPUTS" = 1 ]; then
	mkdir -p "$OUT/artifacts"
	say "copying the outputs to the share"
	for f in rootfs-$VERSION.tar rootfs-$VERSION.zfs-modules.tar rootfs-$VERSION.packages rootfs-$VERSION.lock rootfs-$VERSION.sizes \
		zfsbootmenu.efi flintwall-$VERSION-installer.efi flintwall-$VERSION.iso flintwall-$VERSION-usb.img flintwall-$VERSION-x86_64.fwi; do
		[ -f "$B/out/$f" ] && cp "$B/out/$f" "$OUT/artifacts/"
	done
fi
dmesg >"$OUT/dmesg.txt" 2>&1
echo "$rc" >"$OUT/rc"

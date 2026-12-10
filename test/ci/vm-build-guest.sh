#!/bin/sh
# Runs inside the builder VM (test/ci/vm-test.sh with VM_ROLE=build), as root, from the copy of the
# checkout in /root/src, and builds the image the way test/os/run-all.sh's build stage does: our own
# packages (build-ours.sh), the docs site, the root file system, ZFSBootMenu, the installer media and a
# release file, then writes what each stage took, the disk it used and the SHA-256 of every output to
# the share, /mnt/ci/out:
#
#   rc            0 if every stage passed, else the number of the first that didn't (said on the console)
#   stages.tsv    stage, seconds, exit code, disk used (KiB) when it ended
#   disk.txt      the disk's size, and the most of it that was used at any time (sampled every 5 s)
#   hashes.txt    "<sha256>  <name>" for each output
#   builder.txt   what the builder is: kernel, ZFS kernel module or not, packages
#   build.log     the console
#   artifacts/    the outputs themselves, only with COPY_OUTPUTS=1
#
# From /mnt/ci/env: VERSION, SOURCE_DATE_EPOCH, GIT_COMMIT, COPY_OUTPUTS. The Go and Rust programs, and
# a throwaway release key, are in the checkout's relbuild-bin and relbuild-key (the workflow puts them
# there). Nothing made here is a release: the .fwi is signed by a key that isn't in the image's trust list.
set -u
CI=/mnt/ci
OUT=$CI/out
SRC=/root/src
B=/root/build
export HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
VERSION=0.1.0
SOURCE_DATE_EPOCH=
GIT_COMMIT=
COPY_OUTPUTS=0
UPDATE_MANIFEST=0
# shellcheck disable=SC1091
[ -f "$CI/env" ] && . "$CI/env"
mkdir -p "$OUT"
: >"$OUT/stages.tsv"

say() { echo "== $(date -u +%H:%M:%S) $*"; }
used_kb() { df -k / | awk 'NR == 2 { print $3 }'; }

main() {
	[ "$(id -u)" = 0 ] || return 90
	[ -n "$SOURCE_DATE_EPOCH" ] && [ -n "$GIT_COMMIT" ] || {
		echo "vm-build-guest: SOURCE_DATE_EPOCH and GIT_COMMIT must come from the env file" >&2
		return 91
	}
	# Disk use, sampled while everything runs.
	# Its output goes nowhere: it is started inside main, whose output is a pipe to tee, and a background
	# process holding that pipe open kept tee, and so the VM, from ending after a failed stage (the first
	# run of build-image sat for two hours after build-rootfs.sh failed).
	(while :; do
		echo "$(date +%s) $(used_kb)" >>/root/df.log
		sleep 5
	done) >/dev/null 2>&1 &
	echo $! >/root/sampler.pid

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
	mkdir -p "$B/out" "$B/bin"
	n=0
	stage() {
		name=$1
		shift
		n=$((n + 1))
		say "stage $n: $name"
		t0=$(date +%s)
		# Each stage's function returns at its first failure itself: set -e does not hold here, as this
		# subshell is a command of a list (stage ... || return), and a failed build-ours.sh once read as a
		# pass (run 48674721031: its BIRD fetch failed, the stage said exit 0, and the next stage found no packages).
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
		# check-helpers.sh reads (A-1700); and the programs, as the workflow built them.
		cp -a "$SRC/image" "$SRC/site" "$B/" || return 1
		rm -rf "$B/site/public"
		mkdir -p "$B/cmd"
		cp -a "$SRC/cmd/flintwalld" "$B/cmd/"
		cp -a "$SRC/internal" "$B/"
		cp -a "$SRC/relbuild-bin/." "$B/bin/"
		echo "$GIT_COMMIT" >"$B/commit"
		# A build that resolves from a lockfile another build made (relbuild-lock, from build A) takes
		# that lockfile and manifest as the image's own, as a release build takes the repo's.
		if [ -f "$SRC/relbuild-lock/packages.lock" ]; then
			cp "$SRC/relbuild-lock/packages.lock" "$B/image/packages.lock"
			cp "$SRC/relbuild-lock/packages.manifest" "$B/image/packages.manifest"
			echo "the lockfile and manifest are build A's, not the repo's"
		fi
	}
	buildenv() {
		export VERSION SOURCE_DATE_EPOCH GIT_COMMIT UPDATE_MANIFEST BIN="$B/bin" OUT="$B/out"
		export OURS="$(cat "$B/ours.list" 2>/dev/null)"
		[ ! -d "$B/out/docs-$VERSION" ] || export DOCS="$B/out/docs-$VERSION"
		cd "$B"
	}
	ours() {
		buildenv
		sh image/build/build-ours.sh "$B/ours" >"$B/ours.list" || return 1
		cat "$B/ours.list"
	}
	docs() {
		buildenv
		sh image/build/build-docs.sh || return 1
	}
	rootfs() {
		buildenv
		sh image/build/build-rootfs.sh || return 1
		# With UPDATE_MANIFEST=1 the build resolved its own lockfile (the repo's had drifted from Alpine's
		# mirror): it is the image's from here on, as run-all.sh does, so the release names its hash.
		if [ "$UPDATE_MANIFEST" = 1 ]; then
			cp "$B/out/rootfs-$VERSION.lock" "$B/image/packages.lock"
			cp "$B/out/rootfs-$VERSION.packages" "$B/image/packages.manifest"
		fi
	}
	zbm() {
		buildenv
		sh image/build/make-zbm.sh || return 1
	}
	installer() {
		buildenv
		sh image/build/make-installer.sh || return 1
	}
	release() {
		buildenv
		key=$B/release.key
		cp "$SRC/relbuild-key/release.key" "$key"
		chmod 600 "$key"
		ALLOW_EMPTY_TRUST=1 RELEASE_KEY=$key FW_RELEASE="$B/bin/fw-release" sh image/build/make-release.sh || return 1
		rm -f "$key"
	}

	trap 'echo "vm-build-guest: stopped by a signal" >&2' TERM
	# STAGES, from the env file, names the stages to run (default all): a VM-only check of one stage.
	want() { case " ${STAGES:-sync ours docs rootfs zbm installer release} " in *" $1 "*) return 0 ;; esac; return 1; }
	for st in sync_tree:sync ours:ours docs:docs rootfs:rootfs zbm:zbm installer:installer release:release; do
		if want "${st#*:}"; then stage "${st#*:}" "${st%%:*}" || return $?; fi
	done
	echo ok >/root/main.ok
}

hashes() {
	(
		cd "$B" || exit 0
		for f in out/rootfs-$VERSION.tar out/rootfs-$VERSION.zfs-modules.tar out/rootfs-$VERSION.packages out/rootfs-$VERSION.lock \
			out/zfsbootmenu.efi out/flintwall-$VERSION-installer.efi out/flintwall-$VERSION.iso out/flintwall-$VERSION-usb.img \
			out/flintwall-$VERSION-x86_64.fwi bin/*; do
			[ -f "$f" ] && sha256sum "$f"
		done
	) >"$OUT/hashes.txt" 2>&1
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
}

rm -f /root/main.ok /root/df.log
main 2>&1 | tee "$OUT/build.log"
rc=1
[ ! -f /root/main.ok ] || rc=0
kill "$(cat /root/sampler.pid 2>/dev/null)" 2>/dev/null
hashes
# The most disk used at any time, and the disk's size.
{
	echo "size KiB: $(df -k / | awk 'NR == 2 { print $2 }')"
	echo "used at the end KiB: $(used_kb)"
	echo "peak used KiB: $(awk '{ if ($2 > m) m = $2 } END { print m + 0 }' /root/df.log 2>/dev/null)"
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
mkdir -p "$OUT/lock"
cp "$B/out/rootfs-$VERSION.lock" "$OUT/lock/packages.lock" 2>/dev/null
cp "$B/out/rootfs-$VERSION.packages" "$OUT/lock/packages.manifest" 2>/dev/null
dmesg >"$OUT/dmesg.txt" 2>&1
echo "$rc" >"$OUT/rc"

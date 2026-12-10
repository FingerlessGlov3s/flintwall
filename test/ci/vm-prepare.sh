#!/bin/sh
# Runs inside the Alpine chroot that `vm-test.sh prepare` makes, as root, and turns Alpine's mini
# root file system into the test VM's: the image's packages, our own builds of BIRD, keepalived and
# libnetfilter_conntrack, the test tools, and a boot that runs the tests and powers off.
#
#   chroot <tree> /bin/sh /tmp/fwsrc/test/ci/vm-prepare.sh /tmp/fwsrc <mirror> <branch>
#
# BIRD, keepalived and libnetfilter_conntrack are built here from source, by the image's own
# image/build/build-ours.sh, with the image's patches, rather than taken from Alpine's packages:
# the tests are of the daemons the image ships, and several fixes they check for exist only in our
# patches (libnetfilter_conntrack's stops conntrackd aborting with timestamps on, A-84; BIRD's are
# in image/patches/bird, D-80). It costs about ten minutes on a cold cache, and the result is cached
# with the rest of the tree, keyed on the build scripts, the pins and the patches (vm-test.sh key).
set -eu
SRC=${1:?the copy of the repo}
MIRROR=${2:?the Alpine mirror}
BRANCH=${3:?the Alpine branch}

die() {
	echo "vm-prepare: $*" >&2
	exit 1
}
say() { echo "== $(date -u +%H:%M:%S) $*"; }
list() { grep -v '^#' "$1" | sed 's/#.*//' | tr -s ' \t' '\n\n' | grep -v '^$'; }

# The role the VM is for: "test" (the default) runs the Go tests; "build" is a builder for the image,
# with the packages image/build/setup-builder.sh installs in place of the image's own and the test
# tools (test/ci/vm-build-guest.sh runs the build in it, and image/build/build-ours.sh builds BIRD,
# keepalived and libnetfilter_conntrack there, at run time, so the build's own time includes them).
ROLE=${4:-test}

install_test_packages() {
	# main, and community only for a package asked for as name@community, as the image's build has it.
	printf '%s/%s/main\n@community %s/%s/community\n' "$MIRROR" "$BRANCH" "$MIRROR" "$BRANCH" >/etc/apk/repositories
	apk update --no-progress
	say "our own builds (image/build/build-ours.sh)"
	apk add --no-progress alpine-sdk
	# Alpine's GitLab answers GitHub's hosted runners with HTTP 418, so the recipes come from its GitHub
	# mirror of aports, at the same pinned commit. Where they come from doesn't matter to what is built:
	# the build scripts check every file against image/build/supply.pins and stop on any difference. The
	# shim is first on PATH only while they run.
	realwget=$(command -v wget) || die "no wget"
	cat >/usr/local/bin/wget <<-EOF
	#!/bin/sh
	for a; do
		shift
		case \$a in
		https://gitlab.alpinelinux.org/alpine/aports/-/raw/*) a=https://raw.githubusercontent.com/alpinelinux/aports/\${a#https://gitlab.alpinelinux.org/alpine/aports/-/raw/} ;;
		esac
		set -- "\$@" "\$a"
	done
	exec $realwget "\$@"
	EOF
	chmod 755 /usr/local/bin/wget
	OURS=$(sh "$SRC/image/build/build-ours.sh" /var/tmp/flintwall-ours)
	rm -f /usr/local/bin/wget
	[ -n "$(echo "$OURS" | tr -d ' ')" ] || die "build-ours.sh built nothing: image/packages.lock should name our builds"
	REPO_OPTS=""
	for o in $OURS; do
		cp "$o"/*.rsa.pub /etc/apk/keys/
		REPO_OPTS="$REPO_OPTS --repository $o"
	done

	say "the image's packages (image/packages.txt) and the test tools (test/ci/vm-packages.txt)"
	# shellcheck disable=SC2046,SC2086
	apk add --no-progress $REPO_OPTS $(list "$SRC/image/packages.txt") $(list "$SRC/test/ci/vm-packages.txt")
	apk del --no-progress alpine-sdk >/dev/null
	rm -rf /var/tmp/flintwall-ours /var/cache/apk/*

	apk info -v 2>/dev/null | sort >/var/tmp/installed
	installed() { grep -E "^$1-[0-9][^-]*-r[0-9]+\$" /var/tmp/installed || echo none; }
	# Each of ours must be what got installed, never Alpine's.
	for p in $(sed -n 's/^\([a-z_-]*\)-[0-9].*-r1[0-9][0-9]$/\1/p' "$SRC/image/packages.lock"); do
		v=$(installed "$p")
		case $v in *-r1[0-9][0-9]) echo "ours: $v" ;; *) die "$p is $v, not our build" ;; esac
	done
	# Said, not failed: Alpine moves packages on (the kernel about weekly), and the VM takes the newest of
	# the branch, where the image's lockfile is moved on purpose.
	awk 'NR == FNR { have[$0] = 1; next } !($0 in have) { print }' /var/tmp/installed "$SRC/image/packages.lock" >/var/tmp/lockdiff || true
	if [ -s /var/tmp/lockdiff ]; then
		echo "Not as image/packages.lock has it (the VM has the branch's newest):"
		while read -r l; do
			n=$(echo "$l" | sed -E 's/-[0-9][^-]*-r[0-9]+$//')
			echo "  lock $l, VM $(installed "$n")"
		done </var/tmp/lockdiff
	fi
	rm -f /var/tmp/installed /var/tmp/lockdiff
}

install_builder_packages() {
	# main and community both, as an Alpine VM has them and setup-builder.sh expects.
	printf '%s/%s/main\n%s/%s/community\n' "$MIRROR" "$BRANCH" "$MIRROR" "$BRANCH" >/etc/apk/repositories
	apk update --no-progress
	say "what the VM itself needs, and the kernel (the image's own: linux-lts)"
	apk add --no-progress alpine-baselayout busybox musl openrc ca-certificates-bundle kmod busybox-openrc \
		busybox-mdev-openrc linux-lts ifupdown-ng e2fsprogs tar zstd
	say "the builder's packages (image/build/setup-builder.sh)"
	NAMESERVER=$(awk '/^nameserver/ { print $2; exit }' /etc/resolv.conf) sh "$SRC/image/build/setup-builder.sh"
	# Alpine's GitLab answers GitHub's hosted runners with HTTP 418, so the aports recipes build-ours.sh
	# fetches come from Alpine's GitHub mirror, at the same pinned commit. Where they come from doesn't
	# matter to what is built: the build scripts check every file against image/build/supply.pins.
	realwget=$(command -v wget) || die "no wget"
	cat >/usr/local/bin/wget <<-EOF
#!/bin/sh
for a; do
	shift
	case \$a in
	https://gitlab.alpinelinux.org/alpine/aports/-/raw/*) a=https://raw.githubusercontent.com/alpinelinux/aports/\${a#https://gitlab.alpinelinux.org/alpine/aports/-/raw/} ;;
	esac
	set -- "\$@" "\$a"
done
exec $realwget "\$@"
EOF
	chmod 755 /usr/local/bin/wget
	rm -rf /var/cache/apk/*
}

if [ "$ROLE" = build ]; then install_builder_packages; else install_test_packages; fi

say "system"
KVER=$(ls /lib/modules)
[ "$(echo "$KVER" | wc -l)" -eq 1 ] || die "expected one kernel, found: $KVER"
case $KVER in *-lts) ;; *) die "the kernel is $KVER, not linux-lts" ;; esac
echo "kernel: $KVER"
echo 'features="base virtio ext4"' >/etc/mkinitfs/mkinitfs.conf
mkinitfs -o /boot/initramfs-lts "$KVER"

# What every lab VM has (test/net/README.md): the notify user, and cgroup2.
id flintwall-notify >/dev/null 2>&1 || adduser -S -D -H flintwall-notify
# The image's sysctls and module options, so the kernel is set up as a box's is.
cp "$SRC"/image/overlay/etc/sysctl.d/* /etc/sysctl.d/
cp "$SRC"/image/overlay/etc/modprobe.d/* /etc/modprobe.d/

cat >/etc/fstab <<'EOF'
/dev/vda	/	ext4	rw,relatime	0	1
cgroup2	/sys/fs/cgroup	cgroup2	defaults	0	0
EOF
echo flintwall-ci >/etc/hostname
cat >/etc/network/interfaces <<'EOF'
auto lo
iface lo inet loopback

auto eth0
iface eth0 inet static
	address 10.0.2.15/24
	gateway 10.0.2.2
EOF
# That is QEMU's user network, fixed (vm-test.sh writes its resolver, 10.0.2.3, into resolv.conf). No
# DHCP client runs: the tests start and stop dhcpcd themselves, and a system one would hold its
# control socket. IPv6 comes from the kernel's SLAAC on QEMU's adverts.
# As the image has it (build-rootfs.sh): sshd is the PAM build, which the tests run by that name.
[ -e /usr/sbin/sshd ] || ln -s sshd.pam /usr/sbin/sshd
# No getty: init runs the tests once the default runlevel is up, on the console, then powers off.
cat >/etc/inittab <<'EOF'
::sysinit:/sbin/openrc sysinit
::sysinit:/sbin/openrc boot
::wait:/sbin/openrc default
::once:/usr/local/sbin/flintwall-ci-boot
::ctrlaltdel:/sbin/poweroff
::shutdown:/sbin/openrc shutdown
EOF
mkdir -p /usr/local/sbin
cat >/usr/local/sbin/flintwall-ci-boot <<'EOF'
#!/bin/sh
# Mounts the share vm-test.sh gives the VM, unpacks the checkout from it and runs its
# test/ci/vm-guest-run.sh, then powers off. Whatever goes wrong, the VM still powers off, and the host
# sees no rc file and says so.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root
echo "flintwall-ci: booted $(uname -r), $(cat /etc/alpine-release)"
mkdir -p /mnt/ci /root/src
modprobe 9pnet_virtio 2>/dev/null
if ! mount -t 9p -o trans=virtio,version=9p2000.L,msize=1048576 ci /mnt/ci; then
	echo "flintwall-ci: no share to mount: nothing to run"
elif ! tar -C /root/src --no-same-owner -xf /mnt/ci/src.tar; then
	echo "flintwall-ci: the checkout didn't unpack"
else
	GUEST=test/ci/vm-guest-run.sh
	# shellcheck disable=SC1091
	[ -f /mnt/ci/env ] && . /mnt/ci/env
	sh "/root/src/$GUEST"
fi
sync
umount /mnt/ci 2>/dev/null
poweroff
EOF
chmod 755 /usr/local/sbin/flintwall-ci-boot

add() { [ -e "/etc/init.d/$1" ] || die "no service $1"; mkdir -p "/etc/runlevels/$2"; ln -sf "/etc/init.d/$1" "/etc/runlevels/$2/$1"; }
for s in devfs mdev sysfs hwdrivers; do add "$s" sysinit; done
for s in modules sysctl hostname bootmisc root localmount networking seedrng; do add "$s" boot; done
for s in killprocs mount-ro; do add "$s" shutdown; done
# Last, as the chroot used the host's until now: QEMU's user network's resolver.
echo "nameserver 10.0.2.3" >/etc/resolv.conf
say "ready: $(cat /etc/alpine-release), $KVER, $(apk info 2>/dev/null | wc -l) packages"

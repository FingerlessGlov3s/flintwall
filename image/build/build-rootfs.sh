#!/bin/sh
# Builds a boot environment's contents from Alpine packages, with apk --root, and packs them as a
# tar: the "Build" step of the release pipeline in docs/spec/09-updates.md. M10 adds the signing and
# the private mirror. Nothing here is specific to one box: a box's own settings come from the
# installer, and live outside the image.
#
#   VERSION=1.0.0 BIN=<dir with fw-platform, flintwalld, flint, flint-auth, flintwall-logd, flintwall-hook,
#   flintwall-kea-hook, flintwall-web, fw-notify, fw-addon-run, flintwall-connlog> OUT=<dir> sh build-rootfs.sh
#
# Output: $OUT/rootfs-$VERSION.tar, $OUT/rootfs-$VERSION.packages, $OUT/rootfs-$VERSION.sizes.
#
# With UPDATE_MANIFEST=1, the package list and lockfile are written to $OUT for copying back to the
# repo, rather than being checked. That's how a new kernel gets in, on purpose.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=$HERE/..
. "$IMAGE/platform.conf"
# Another Alpine branch than platform.conf's, from one commit, with its own lockfile, manifest and
# budget in image/branches/<branch>. Nothing falls back to the default branch's (A-603).
FILES=$IMAGE
if [ -n "${BUILD_BRANCH:-}" ] && [ "$BUILD_BRANCH" != "$ALPINE_BRANCH" ]; then
	FILES=$IMAGE/branches/$BUILD_BRANCH
	[ -f "$FILES/budget.conf" ] || {
		echo "build-rootfs: no budget for $BUILD_BRANCH in $FILES: see image/branches/README.md" >&2
		exit 1
	}
	if [ "${UPDATE_MANIFEST:-0}" != 1 ] && { [ ! -f "$FILES/packages.lock" ] || [ ! -f "$FILES/packages.manifest" ]; }; then
		echo "build-rootfs: no lockfile and manifest for $BUILD_BRANCH in $FILES. UPDATE_MANIFEST=1 makes them" >&2
		exit 1
	fi
	ALPINE_BRANCH=$BUILD_BRANCH
fi
: "${VERSION:?set VERSION, such as 1.0.0}"
: "${BIN:?set BIN to the directory holding the static Go binaries, flintwall-connlog and flintwall-logd}"
: "${OUT:?set OUT to the output directory}"
MIRROR=${MIRROR:-https://dl-cdn.alpinelinux.org/alpine/$ALPINE_BRANCH}
. "$HERE/epoch-lib.sh"
EPOCH=$(build_epoch "$HERE") || exit 1
R=${ROOTFS_DIR:-/root/m1-rootfs-$VERSION}

# Deleted before packing, by file list. apk del refuses: linux-lts, zfs-lts and zfs all depend on
# mkinitfs, which depends on apk-tools. libapk, lddtree and scanelf are theirs alone.
BUILD_ONLY="apk-tools libapk mkinitfs lddtree scanelf"

die() {
	echo "build-rootfs: $*" >&2
	exit 1
}

# Our own builds (image/patches, D-80, D-78): repositories as build-libnfct.sh, build-bird.sh and
# build-keepalived.sh write them, each index signed by the key beside it. OURS is one or more, separated
# by spaces. The lockfile names their releases (r100 and up, above Alpine's), so a build without one
# stops at the lockfile, and a box never gets Alpine's unpatched one by accident (A-774, A-1699).
OURS=${OURS:-}
if [ -n "$OURS" ] && ! grep -q -- '-r1[0-9][0-9]$' "$FILES/packages.lock" 2>/dev/null; then
	echo "OURS isn't used: $FILES/packages.lock names none of our builds"
	OURS=""
fi
if [ -z "$OURS" ] && grep -q -- '-r1[0-9][0-9]$' "$FILES/packages.lock" 2>/dev/null; then
	die "packages.lock names our own builds ($(grep -- '-r1[0-9][0-9]$' "$FILES/packages.lock" | tr '\n' ' ')): set OURS to their repositories, as image/build/build-libnfct.sh, build-bird.sh and build-keepalived.sh make them"
fi

# A failed earlier run can leave /dev and /proc bind-mounted in here: unmount them, or stop, before
# anything is deleted.
. "$HERE/mount-lib.sh"
. "$HERE/scripts-lib.sh"
fw_clear_tree "$R" || die "$R has mounts left from an earlier run that won't unmount: nothing was deleted"
mkdir -p "$R/etc/apk/keys" "$OUT"
cp /etc/apk/keys/* "$R/etc/apk/keys/"
# community is tagged: only a package asked for as name@community comes from it, with what it needs (A-3302).
printf '%s/main\n@community %s/community\n' "$MIRROR" "$MIRROR" >"$R/etc/apk/repositories"
REPO_OPTS=""
for o in $OURS; do
	ls "$o"/*.rsa.pub >/dev/null 2>&1 || die "no signing key in $o"
	[ -f "$o/x86_64/APKINDEX.tar.gz" ] || die "no x86_64/APKINDEX.tar.gz in $o"
	cp "$o"/*.rsa.pub "$R/etc/apk/keys/"
	REPO_OPTS="$REPO_OPTS --repository $o"
done

echo "== installing packages"
PACKAGES=$(grep -v '^#' "$IMAGE/packages.txt" | grep -v '^$' | tr '\n' ' ')
# Another branch may name a package differently: its packages.replace has "<ours> <its>" lines, and
# one that names nothing on the right drops it (A-603). A replaced name that isn't asked for is a
# mistake in the file, and stops the build.
if [ "$FILES" != "$IMAGE" ] && [ -f "$FILES/packages.replace" ]; then
	while read -r ours theirs; do
		case "$ours" in "" | "#"*) continue ;; esac
		case " $PACKAGES " in *" $ours "*) ;; *) echo "build-rootfs: packages.replace names $ours, which packages.txt doesn't ask for" >&2; exit 1 ;; esac
		PACKAGES=$(echo " $PACKAGES " | sed "s/ $ours / $theirs /")
	done <"$FILES/packages.replace"
	echo "packages for $ALPINE_BRANCH: $PACKAGES"
fi
# Packages whose install scripts make a system account, added after Alpine's had theirs. adduser -S
# takes the lowest free uid, so one added in the same transaction can take a uid an older image gave
# another daemon: bird took 101, chrony's, and moved chrony, dhcpcd, kea, radvd and unbound up one,
# while their files on the state dataset keep the old numbers (A-1699). Added last, each takes the next
# free uid, and the uids boxes already have stay as they are (checked below).
LATE="bird usbmuxd@community"
EARLY=$PACKAGES
for p in $LATE; do EARLY=$(echo " $EARLY " | sed "s/ $p / /"); done
# shellcheck disable=SC2086
apk --root "$R" --initdb --arch x86_64 --no-cache --no-interactive $REPO_OPTS add $EARLY $BUILD_ONLY
late=""
for p in $LATE; do case " $PACKAGES " in *" $p "*) late="$late $p" ;; esac; done
if [ -n "$late" ]; then
	# shellcheck disable=SC2086
	apk --root "$R" --arch x86_64 --no-cache --no-interactive $REPO_OPTS add $late
fi

# Merged /usr from the start, as Alpine will require it: /bin, /sbin and /lib become links into /usr.
merge-usr -r "$R" >/dev/null
[ -L "$R/bin" ] && [ -L "$R/sbin" ] && [ -L "$R/lib" ] || die "/usr isn't merged"

KVER=$(ls "$R/lib/modules")
[ "$(echo "$KVER" | wc -l)" -eq 1 ] || die "expected one kernel, found: $KVER"
echo "kernel: $KVER"

echo "== package list and lockfile (T-OS-2)"
# What's in the image, with the exact versions, as a lockfile. Taken before the database goes.
apk --root "$R" --no-cache info -v 2>/dev/null | sort >"$OUT/all-versions.txt"
for pkg in $BUILD_ONLY; do
	sed -i "/^$pkg-[0-9]/d" "$OUT/all-versions.txt"
done
sed -E 's/-[0-9][^-]*-r[0-9]+$//' "$OUT/all-versions.txt" | sort >"$OUT/rootfs-$VERSION.packages"
cp "$OUT/all-versions.txt" "$OUT/rootfs-$VERSION.lock"
if [ "${UPDATE_MANIFEST:-0}" != 1 ]; then
	diff -u "$FILES/packages.manifest" "$OUT/rootfs-$VERSION.packages" || die "the package list differs from packages.manifest"
	if ! diff -u "$FILES/packages.lock" "$OUT/rootfs-$VERSION.lock"; then
		# Alpine moves the kernel about weekly, and removes the old one. That's a fact of the
		# mirror, which M10 replaces with our own. The package set above still has to match.
		if [ "${ALLOW_NEWER:-0}" = 1 ]; then
			echo "warning: versions moved from packages.lock, ALLOW_NEWER=1 so going on"
		else
			die "versions differ from packages.lock. UPDATE_MANIFEST=1 takes the new ones on purpose"
		fi
	fi
fi

echo "== overlay"
# Owned by root, whoever checked this out. --no-overwrite-dir keeps / and /etc as the packages made them.
tar -C "$IMAGE/overlay" --owner=0 --group=0 --exclude='*.gitkeep' -cf - etc usr | tar -C "$R" --no-overwrite-dir -xf -
# Every script the overlay ships, not a list of names that a new one is left off: git holds them at 644.
fw_mark_scripts "$R"
chmod 644 "$R"/etc/ssh/sshd_config "$R"/etc/pam.d/sshd "$R"/etc/flintwall/* "$R"/etc/modprobe.d/flintwall.conf
# The package's drop-in directory, which the image's sshd_config doesn't include. Empty, as it ships.
[ -z "$(ls -A "$R/etc/ssh/sshd_config.d" 2>/dev/null)" ] || die "something is in /etc/ssh/sshd_config.d, which nothing reads"
sed "s/^ALPINE_BRANCH=.*/ALPINE_BRANCH=$ALPINE_BRANCH/" "$IMAGE/platform.conf" >"$R/etc/flintwall/platform.conf"

# Which modules load when. The list itself is what the tree is pruned to.
grep -v '^#' "$IMAGE/modules.allow" | awk 'NF { print $1 }' >"$R/etc/flintwall/modules.allow"
grep -v '^#' "$IMAGE/modules.allow" | awk '$2 == "core" { print $1 }' >"$R/etc/flintwall/modules.core"

echo "== Go binaries"
# Static, as all Flintwall Go binaries are. flint is every user's login shell, so it's in /usr/bin.
for b in fw-platform fw-update flintwalld; do
	install -m 0755 "$BIN/$b" "$R/usr/sbin/$b"
done
install -m 0755 "$BIN/flint" "$R/usr/bin/flint"
# The image has only openssh-server-pam's sshd.pam. Alpine's sshd service runs it only when
# `sshd.pam -G` on the config says UsePAM yes, and otherwise /usr/sbin/sshd, which no package here
# ships: a trial boot in M10's ninth lab round fell back to it, "/usr/sbin/sshd: not found", and the
# box had no SSH. sshd is the PAM build whatever the service decides, and a config it can't read
# then fails with sshd's own words.
[ -x "$R/usr/sbin/sshd.pam" ] || die "no /usr/sbin/sshd.pam"
[ ! -e "$R/usr/sbin/sshd" ] || die "a package now ships /usr/sbin/sshd: decide which sshd the image runs"
ln -s sshd.pam "$R/usr/sbin/sshd"
# flint-auth, setuid root (A-462). The CLI's rescue set runs its rescue-shell when the core isn't
# answering, which needs root (A-125). sshd runs its keys command as flintauth, PAM and the console's
# login as root, and every run but rescue-shell drops to the real ids before anything else. Every
# directory on the way is root's and not writable by others, as sshd checks.
install -m 4755 "$BIN/flint-auth" "$R/usr/libexec/flintwall/flint-auth"
# What pppd and dhcpcd run on a WAN's events, and what Kea's run_script runs on a lease's, each
# reporting to the core on its socket. Where the core's flags name them.
install -m 0755 "$BIN/flintwall-hook" "$R/usr/libexec/flintwall/flintwall-hook"
install -m 0755 "$BIN/flintwall-kea-hook" "$R/usr/libexec/flintwall/flintwall-kea-hook"
# The web and API services' process: the core runs it as flintweb, with no capabilities, handing it
# the sockets (A-1531).
install -m 0755 "$BIN/flintwall-web" "$R/usr/libexec/flintwall/flintwall-web"
# What the core runs, as flintwall-notify, to send a trigger's webhook.
install -m 0755 "$BIN/fw-notify" "$R/usr/libexec/flintwall/fw-notify"
# The addon sandbox's init, which the core starts as root in an addon's namespaces and cgroup (A-1747).
# Static, as the sandbox's root holds nothing it could load.
install -m 0755 "$BIN/fw-addon-run" "$R/usr/libexec/flintwall/fw-addon-run"
# The key addons are checked against until releases are set up: a DEVELOPMENT key, named so in the
# file and the directory, whose secret half is a lab's and never in the repo (A-1747). Every key in
# this directory is a project key; the release build replaces the file with the release key.
mkdir -p "$R/usr/share/flintwall/addon/keys"
install -m 0644 "$IMAGE/addon/keys/"*.pub "$R/usr/share/flintwall/addon/keys/"
[ -n "$(ls "$R/usr/share/flintwall/addon/keys/")" ] || die "no addon key in the image"
echo "== docs"
# The docs site, built for this version by build-docs.sh (A-4373): read-only on the image, under the one directory the
# web process serves at /docs/<version>/. Without it the interface draws its own reference page from the schema, so a
# build with no docs says so (NO_DOCS=1, for the checks that do not look at them) and is never silent.
if [ "${NO_DOCS:-0}" = 1 ]; then
	echo "NO_DOCS=1: this image carries no docs site"
else
	: "${DOCS:?set DOCS to the built docs site (build-docs.sh writes OUT/docs-VERSION), or NO_DOCS=1}"
	{ [ -f "$DOCS/index.html" ] || [ -f "$DOCS/index.html.gz" ]; } && [ -f "$DOCS/pagefind/pagefind-entry.json" ] || die "$DOCS is not a built docs site"
	mkdir -p "$R/usr/share/flintwall/docs"
	cp -a "$DOCS" "$R/usr/share/flintwall/docs/$VERSION"
	chown -R 0:0 "$R/usr/share/flintwall/docs"
fi
echo "== Rust binaries"
# Static for musl, built beside the Go binaries from the same commit (rust/, A-765, A-801). The
# connection log: the core runs it as flintconn, with no capabilities, handing it the sockets it
# reads. Logging: OpenRC starts it as root, and it drops to flintlog itself (A-434).
for b in flintwall-connlog flintwall-logd; do
	[ "$(head -c 4 "$BIN/$b" | tail -c 3)" = ELF ] || die "$b isn't an ELF binary"
done
install -m 0755 "$BIN/flintwall-connlog" "$R/usr/libexec/flintwall/flintwall-connlog"
install -m 0755 "$BIN/flintwall-logd" "$R/usr/sbin/flintwall-logd"
# The keys every box trusts from its first boot, and the key chain as it was at this build (A-340).
# Operator keys, such as the lab's, are never here: they're added on the box (A-604).
mkdir -p "$R/usr/share/flintwall/update"
install -m 0644 "$IMAGE/update/keys" "$IMAGE/update/keychain" "$IMAGE/update/sources" "$R/usr/share/flintwall/update/"

echo "== the logging user (A-434)"
# flintwall-logd runs as this, with a fixed uid, as its files on the state and log datasets outlive
# the image. It owns nothing in the image, and can't log in.
LOGD_UID=990
[ -z "$(awk -F: -v u=$LOGD_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $LOGD_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$LOGD_UID '$3 == g' "$R/etc/group")" ] || die "gid $LOGD_UID is taken in the packages' group"
! grep -q '^flintlog:' "$R/etc/passwd" || die "the packages now make a flintlog user"
echo "flintlog:x:$LOGD_UID:$LOGD_UID:Flintwall logging:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintlog:x:$LOGD_UID:" >>"$R/etc/group"
echo "flintlog:!::0:::::" >>"$R/etc/shadow"

echo "== the connection log's user (A-765)"
# flintwall-connlog runs as this, with no capabilities: the core opens the netlink sockets it reads.
# Its group may connect to logd's socket for it, where it may only submit connection records.
CONNLOG_UID=992
[ -z "$(awk -F: -v u=$CONNLOG_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $CONNLOG_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$CONNLOG_UID '$3 == g' "$R/etc/group")" ] || die "gid $CONNLOG_UID is taken in the packages' group"
! grep -q '^flintconn:' "$R/etc/passwd" || die "the packages now make a flintconn user"
echo "flintconn:x:$CONNLOG_UID:$CONNLOG_UID:Flintwall connection log:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintconn:x:$CONNLOG_UID:" >>"$R/etc/group"
echo "flintconn:!::0:::::" >>"$R/etc/shadow"

echo "== the web process's user (A-1531)"
# flintwall-web runs as this, with no capabilities and no_new_privs. 989 to 994 are taken by the
# accounts above and below it. It owns nothing in the image and can't log in; the core makes its
# tmpfs directory and hands it its sockets.
WEB_UID=988
[ -z "$(awk -F: -v u=$WEB_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $WEB_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$WEB_UID '$3 == g' "$R/etc/group")" ] || die "gid $WEB_UID is taken in the packages' group"
! grep -q '^flintweb:' "$R/etc/passwd" || die "the packages now make a flintweb user"
echo "flintweb:x:$WEB_UID:$WEB_UID:Flintwall web:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintweb:x:$WEB_UID:" >>"$R/etc/group"
echo "flintweb:!::0:::::" >>"$R/etc/shadow"

echo "== the container fetch user (M13-3)"
# A pull's downloads run as this, so an output rule's owner-user flintwall-ctr matches registry
# traffic, and no network code of the containers component runs as root. It's in the base image,
# with or without the component, so a rule naming it always loads. Its uid is fixed, as
# flintwall-ctr checks it before starting a fetch (internal/container/fetch.UID).
CTR_UID=991
[ -z "$(awk -F: -v u=$CTR_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $CTR_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$CTR_UID '$3 == g' "$R/etc/group")" ] || die "gid $CTR_UID is taken in the packages' group"
! grep -q '^flintwall-ctr:' "$R/etc/passwd" || die "the packages now make a flintwall-ctr user"
echo "flintwall-ctr:x:$CTR_UID:$CTR_UID:Flintwall container fetch:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintwall-ctr:x:$CTR_UID:" >>"$R/etc/group"
echo "flintwall-ctr:!::0:::::" >>"$R/etc/shadow"

echo "== the webhook user"
# fw-notify runs as this: the core looks it up by name, and without it every trigger webhook waits in
# the queue. A fixed uid, as an output rule's owner-user matches it, and so the image never changes it.
NOTIFY_UID=993
[ -z "$(awk -F: -v u=$NOTIFY_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $NOTIFY_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$NOTIFY_UID '$3 == g' "$R/etc/group")" ] || die "gid $NOTIFY_UID is taken in the packages' group"
! grep -q '^flintwall-notify:' "$R/etc/passwd" || die "the packages now make a flintwall-notify user"
echo "flintwall-notify:x:$NOTIFY_UID:$NOTIFY_UID:Flintwall webhooks:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintwall-notify:x:$NOTIFY_UID:" >>"$R/etc/group"
echo "flintwall-notify:!::0:::::" >>"$R/etc/shadow"

echo "== the updater's fetch user (update flow)"
# fw-update download, and the network half of a check, run as this with no capabilities, so a release
# file the network sends never reaches a root process before its hash is checked, and download-via's
# rules (ip rule uidrange, meta skuid) match the updater's traffic and nothing else. Its uid is fixed,
# as an output rule's owner-user matches it, so the image never changes it (internal/recon/update.UpdaterUID).
UPDATE_UID=994
[ -z "$(awk -F: -v u=$UPDATE_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $UPDATE_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$UPDATE_UID '$3 == g' "$R/etc/group")" ] || die "gid $UPDATE_UID is taken in the packages' group"
! grep -q '^flintwall-update:' "$R/etc/passwd" || die "the packages now make a flintwall-update user"
echo "flintwall-update:x:$UPDATE_UID:$UPDATE_UID:Flintwall update fetch:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintwall-update:x:$UPDATE_UID:" >>"$R/etc/group"
echo "flintwall-update:!::0:::::" >>"$R/etc/shadow"

echo "== the capture user (A-1535, A-1571)"
# tcpdump and the traffic helper run as this, with CAP_NET_RAW and nothing else, so a hostile packet
# meets a parser that owns nothing. Its uid is fixed because it owns the capture dataset's files, which
# outlive the image. The other fixed uids are 950 (flintauth), 990 to 993 and 994 (the updater).
CAP_UID=989
[ -z "$(awk -F: -v u=$CAP_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $CAP_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$CAP_UID '$3 == g' "$R/etc/group")" ] || die "gid $CAP_UID is taken in the packages' group"
! grep -q '^flintcap:' "$R/etc/passwd" || die "the packages now make a flintcap user"
echo "flintcap:x:$CAP_UID:$CAP_UID:Flintwall packet capture:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintcap:x:$CAP_UID:" >>"$R/etc/group"
echo "flintcap:!::0:::::" >>"$R/etc/shadow"

echo "== the bandwidth test's user (A-2378)"
# iperf3 parses what its peer sends, so it runs as an account of its own with no capabilities and no
# files, and a fault in it does not reach the saved captures flintcap owns. The core's --bandwidth-user
# defaults to it. The other fixed uids are 988 to 994 and 950.
IPERF_UID=987
[ -z "$(awk -F: -v u=$IPERF_UID '$3 == u' "$R/etc/passwd")" ] || die "uid $IPERF_UID is taken in the packages' passwd"
[ -z "$(awk -F: -v g=$IPERF_UID '$3 == g' "$R/etc/group")" ] || die "gid $IPERF_UID is taken in the packages' group"
! grep -q '^flintiperf:' "$R/etc/passwd" || die "the packages now make a flintiperf user"
echo "flintiperf:x:$IPERF_UID:$IPERF_UID:Flintwall bandwidth test:/var/empty:/sbin/nologin" >>"$R/etc/passwd"
echo "flintiperf:x:$IPERF_UID:" >>"$R/etc/group"
echo "flintiperf:!::0:::::" >>"$R/etc/shadow"

echo "== a read-only root: where state goes"
mkdir -p "$R/usr/share/flintwall"
# The image has no credential: root's password field is *, which nothing matches.
sed 's/^root:[^:]*:/root:*:/' "$R/etc/shadow" >"$R/usr/share/flintwall/shadow.template"

echo "== accounts"
# The system's own accounts, the base the core writes its users after (A-125). The keys helper's
# account, flintauth, whose group may read the login cache's readable half (A-417), and the group
# every user is in, which the API socket belongs to. Root keeps a shell, for root-login=key (A-300),
# and has no password.
A=$R/usr/share/flintwall/accounts
mkdir -p "$A"
! grep -q '^[^:]*:[^:]*:950:' "$R/etc/passwd" "$R/etc/group" || die "uid or gid 950 is taken in the packages' accounts"
! grep -q '^[^:]*:[^:]*:2000:' "$R/etc/group" || die "gid 2000 is taken in the packages' accounts"
{
	cat "$R/etc/passwd"
	echo 'flintauth:x:950:950:Flintwall login helper:/var/empty:/sbin/nologin'
} >"$A/passwd"
{
	cat "$R/etc/group"
	echo 'flintauth:x:950:'
	echo 'flintwall:x:2000:'
} >"$A/group"
{
	cat "$R/usr/share/flintwall/shadow.template"
	echo 'flintauth:!::0:::::'
} >"$A/shadow"
chmod 644 "$A/passwd" "$A/group"
chmod 600 "$A/shadow"
[ "$(sed -n 's/^root:x:0:0:[^:]*:[^:]*://p' "$A/passwd")" = /bin/sh ] || die "root's shell isn't /bin/sh in the base"
[ "$(sed -n 's/^root:\([^:]*\):.*/\1/p' "$A/shadow")" = '*' ] || die "root has a password in the base"
# The accounts daemons drop to, from their packages: sshd's privilege separation, and the core's
# children. The core keeps the base's accounts, so these are there with users added or not.
# BIRD's on the default branch only: v3.23's test fixture leaves it out (helpers.absent, A-1699).
withbird="bird usbmux"
[ "$FILES" = "$IMAGE" ] || withbird=
for u in sshd flintauth flintlog flintconn flintcap flintiperf flintweb chrony radvd unbound kea $withbird; do
	grep -q "^$u:" "$A/passwd" || die "the base has no $u account"
done
# The packages' accounts keep the uids and gids boxes already have: their files on the state dataset
# outlive the image, and a box updated to an image that moved them would find its daemons' files
# owned by another account (A-1699). A new account takes a new number and is added here.
if [ "$FILES" = "$IMAGE" ]; then
	for want in chrony:101:102 dhcpcd:102:103 kea:103:104 radvd:104:105 unbound:105:106 bird:106:107 usbmux:107:20; do
		name=${want%%:*}
		got=$(awk -F: -v n="$name" '$1 == n { print $1 ":" $3 ":" $4 }' "$A/passwd")
		[ "$got" = "$want" ] || die "the $name account is ${got:-missing}, and boxes have $want: a package's account moved"
	done
fi
# /etc links to the state dataset, where the core writes them. Under its mountpoint, the image's own
# links to the base, so they're the base whenever the state dataset isn't mounted: early in the boot,
# or if it fails. fw-mounts copies the base there on a box whose core hasn't written them yet.
mkdir -p "$R/var/lib/flintwall/accounts"
for f in passwd group shadow; do
	rm -f "$R/etc/$f"
	ln -s "/var/lib/flintwall/accounts/$f" "$R/etc/$f"
	ln -s "/usr/share/flintwall/accounts/$f" "$R/var/lib/flintwall/accounts/$f"
done
# Its service would run its own unbound beside the core's (A-252). Nothing may start it.
rm -f "$R/etc/init.d/unbound" "$R/etc/conf.d/unbound"
# The core runs BIRD and keepalived itself, with its own files and pid files (M11, M12). Their packages'
# services would start a second one, on the packages' sample config (A-1699), so they go too.
rm -f "$R/etc/init.d/bird" "$R/etc/conf.d/bird" "$R/etc/init.d/keepalived" "$R/etc/conf.d/keepalived"
# And usbmuxd's: the core starts it for a phone that needs it, and stops it (A-3303).
rm -f "$R/etc/init.d/usbmuxd" "$R/etc/conf.d/usbmuxd"

# Daemons' own state moves to the state dataset, owners and all. Without this, Kea loses its leases
# and its DHCPv6 server DUID on each boot, and dhcpcd gets a new DUID, which changes its IPv6 lease.
: >"$R/etc/flintwall/state-dirs"
for name in kea dhcpcd net-snmp chrony seedrng; do
	d=$R/var/lib/$name
	if [ -d "$d" ] && [ ! -L "$d" ]; then
		owner=$(chroot "$R" stat -c '%U:%G' "/var/lib/$name")
		mode=$(stat -c '%a' "$d")
		rm -rf "$d"
	else
		owner=root:root
		mode=755
	fi
	ln -s "/var/lib/flintwall/$name" "$d"
	echo "$name $owner $mode" >>"$R/etc/flintwall/state-dirs"
done

# An iPhone's pairing record (A-3307): the pairing service's own directory on the state dataset, given to its
# account at every boot, with /var/lib/lockdown a link to it for what looks there. Default branch only.
if grep -q '^usbmux:' "$A/passwd"; then
	# The package gives the account dialout as its group, which owns the serial ports no login holds. The
	# processes that read what a phone sends get a group of their own, with no member and no file but the
	# records.
	PAIR_GID=986
	[ -z "$(awk -F: -v g=$PAIR_GID '$3 == g' "$A/group")" ] || die "gid $PAIR_GID is taken in the base's group"
	! grep -q '^usbmux:' "$A/group" || die "the base now has a usbmux group: decide what to do with it"
	awk -F: -v g=$PAIR_GID 'BEGIN { OFS = ":" } $1 == "usbmux" { $4 = g } { print }' "$A/passwd" >"$A/passwd.new"
	mv "$A/passwd.new" "$A/passwd"
	chmod 644 "$A/passwd"
	echo "usbmux:x:$PAIR_GID:" >>"$A/group"
	# The package also lists the account as a member of dialout: no member of any other group either.
	awk -F: 'BEGIN { OFS = ":" } {
		n = split($4, m, ","); out = ""
		for (i = 1; i <= n; i++) if (m[i] != "usbmux" && m[i] != "") out = out (out == "" ? "" : ",") m[i]
		$4 = out; print }' "$A/group" >"$A/group.new"
	mv "$A/group.new" "$A/group"
	chmod 644 "$A/group"
	! grep -qE '^[^:]+:[^:]*:[0-9]+:([^:]*,)?usbmux(,|$)' "$A/group" || die "the pairing account is still a member of a group"
	[ "$(awk -F: '$1 == "usbmux" { print $3 ":" $4 }' "$A/passwd")" = "107:$PAIR_GID" ] || die "the pairing account's group was not set"
	[ ! -e "$R/var/lib/lockdown" ] || die "the packages now ship /var/lib/lockdown: decide what to do with it"
	# The daemon opens its own directory to everyone each time it starts, so the records are one level
	# down, in a directory whose owner alone passes.
	ln -s /var/lib/flintwall/lockdown/records "$R/var/lib/lockdown"
	echo "lockdown usbmux:usbmux 700" >>"$R/etc/flintwall/state-dirs"
fi

# The core writes table and protocol names here, for ip route to print (A-77). Nothing in the image
# uses this path, as iproute2's own defaults are in /usr/share.
[ ! -e "$R/etc/iproute2" ] || die "the packages now ship /etc/iproute2: decide what to do with it"
ln -s /var/lib/flintwall/iproute2 "$R/etc/iproute2"
echo "iproute2 root:root 755" >>"$R/etc/flintwall/state-dirs"
# Where an addon's package is put to install it, as the install action's file= names (A-1747). Root's:
# a package is read by the core as root, so nobody else may swap one between the check and the install.
echo "upload root:root 755" >>"$R/etc/flintwall/state-dirs"
echo "upload/addon root:root 700" >>"$R/etc/flintwall/state-dirs"
# And a container's component bundle or image layout, as install, update and load name it (A-1881): the core
# writes both through the API's upload actions, so nobody but root needs to.
echo "upload/container root:root 700" >>"$R/etc/flintwall/state-dirs"

# Generated into /run at boot
ln -sf /run/resolv.conf "$R/etc/resolv.conf"
# The state dataset holds the box's name (A-33). The hostname service reads it through this link.
ln -sf /var/lib/flintwall/hostname "$R/etc/hostname"
# The zone is a link the core makes on the state dataset (A-1421). Dangling, everything is UTC.
ln -sf /var/lib/flintwall/localtime "$R/etc/localtime"

# Mountpoints have to exist in the image. ZFS can't create them under a read-only root.
mkdir -p "$R/config" "$R/var/log" "$R/var/lib/flintwall/metrics" "$R/var/lib/flintwall/ip-database"

# The pool's compatibility= names this file. It comes from zfs-scripts, which is 33 MiB, so copy
# only this one.
mkdir -p "$R/etc/zfs/compatibility.d"
cp /usr/share/zfs/compatibility.d/openzfs-2.3-linux "$R/etc/zfs/compatibility.d/"

echo "== release"
# The security floor (A-810): release.conf's, or SECURITY_FLOOR's when a build sets it. A box keeps
# the highest floor it has booted or committed, and refuses anything older. An image for another
# Alpine branch than platform.conf's is a test image, such as T-UPD-2's v3.23 (A-603), and carries
# none, so the cross-release tests can always go back to it. make-release.sh signs the same value.
FLOOR=${SECURITY_FLOOR-$(sed -n 's/^security-floor=//p' "$IMAGE/release.conf")}
[ "$FILES" = "$IMAGE" ] || FLOOR=
cat >"$R/usr/share/flintwall/manifest" <<EOF
version=$VERSION
built=$EPOCH
security-floor=$FLOOR
alpine_branch=$ALPINE_BRANCH
alpine=$ALPINE_BRANCH
schema=$(cat "$BIN/schema-version")
kernel=$KVER
zfs=$(sed -n 's/^zfs-\([0-9].*\)$/\1/p' "$OUT/all-versions.txt")
commit=${GIT_COMMIT:-unknown}
go=$(cat "$BIN/go-version" 2>/dev/null || echo unknown)
rust=$(cat "$BIN/rust-version" 2>/dev/null || echo unknown)
EOF
cp "$OUT/rootfs-$VERSION.packages" "$R/usr/share/flintwall/packages"
printf 'Flintwall %s\n\nRead-only root: software changes only through a signed image.\n\n' "$VERSION" >"$R/etc/motd"
printf 'Flintwall %s \\n \\l\n\n' "$VERSION" >"$R/etc/issue"

echo "== hostid"
zgenhostid -f -o "$R/etc/hostid" "$HOSTID"

echo "== runlevels"
add_service() {
	[ -e "$R/etc/init.d/$1" ] || die "no service $1"
	ln -sf "/etc/init.d/$1" "$R/etc/runlevels/$2/$1"
}
mkdir -p "$R/etc/runlevels/sysinit" "$R/etc/runlevels/boot" "$R/etc/runlevels/default" "$R/etc/runlevels/shutdown"
# Not the dmesg service: it turns console messages down to emergencies only, against kernel-messages.
for s in devfs mdev sysfs fw-early hwdrivers; do add_service "$s" sysinit; done
# Boot holds everything needed to reach the box: nothing that can be left out goes before it.
# fw-misc, not OpenRC's bootmisc, which cleans under /run on the root and warns on every boot that a
# read-only root can't be (A-122). It relies on these, so the build checks them.
[ -z "$(find "$R/run" -mindepth 1 ! -type d)" ] || die "the root has files under /run, which nothing at boot would clean: $(find "$R/run" -mindepth 1 ! -type d | head -3)"
[ "$(readlink "$R/var/run")" = ../run ] || [ "$(readlink "$R/var/run")" = /run ] || die "/var/run isn't a link to /run"
[ -L "$R/var/lock" ] || die "/var/lock isn't a link into /run"
# flintwall-logd takes BusyBox syslog's place, and owns /dev/log from early boot on (A-435).
for s in fw-mounts seedrng sysctl hostname fw-misc fw-modules fw-zed fw-report flintwall-logd fw-watchdog fw-net sshd; do add_service "$s" boot; done
for s in flintwalld fw-seal fw-consoles fw-trial; do add_service "$s" default; done
for s in killprocs mount-ro; do add_service "$s" shutdown; done

echo "== pruning modules to the allowlist"
sh "$HERE/prune-modules.sh" "$R" "$KVER" "$IMAGE/modules.allow"

echo "== initramfs"
# zfs is the feature the research found missing from the default list. zfshost adds /etc/hostid:
# without it the initramfs imports under another hostid, and the pool looks like someone else's.
echo /etc/hostid >"$R/etc/mkinitfs/features.d/zfshost.files"
echo 'features="base ata scsi nvme usb virtio zfs zfshost"' >"$R/etc/mkinitfs/mkinitfs.conf"
# Unmounted again however this step ends, so a failed mkinitfs can't leave the host's /dev under a
# tree the next run deletes.
trap 'umount "$R/proc" 2>/dev/null; umount "$R/dev" 2>/dev/null' EXIT
mount --bind /dev "$R/dev"
mount -t proc proc "$R/proc"
chroot "$R" mkinitfs -o /boot/initramfs-lts "$KVER"
umount "$R/proc"
umount "$R/dev"
trap - EXIT

# Repacked in a fixed order, with fixed times and no gzip timestamp, so two builds can match.
IR=$(mktemp -d)
# mkinitfs lists a few files by both their merged names, so cpio says it skipped them. Nothing's lost.
(cd "$IR" && gzip -dc "$R/boot/initramfs-lts" | cpio -id --quiet --no-absolute-filenames 2>/dev/null)
# Import the root's pool by its GUID, when the command line gives one, so a stale pool with the same
# name on another disk can't stop the boot (A-82). The build stops if Alpine's init has moved on.
# patch-init.sh takes the import quoted (v3.24) or not (v3.23), with or without -f, and says which
# lines it found if it can't patch each one.
# mkinitfs's base feature copies the builder's /etc/apk/keys into the initramfs, among them the throwaway key
# each builder (and each of our own package builds) signs with, different on every builder: the only
# thing that made two builders' initramfs, and so their root trees, differ (BUILD-REPRO-1). Nothing at
# boot runs apk, and the root has no apk at all, so none of them is wanted there.
rm -f "$IR"/etc/apk/keys/*
sh "$HERE/patch-init.sh" "$IR/init" || die "Alpine's init no longer imports the pool as patch-init.sh expects: see above"
find "$IR" -exec touch -h -d "@$EPOCH" {} +
(cd "$IR" && find . | LC_ALL=C sort | cpio -o -H newc --quiet --reproducible --owner 0:0) | gzip -9 -n >"$R/boot/initramfs-lts.new"
# Everything the box needs to reach its own root must be in there.
for m in zfs spl ahci nvme sd_mod virtio_blk virtio_scsi usb_storage xhci_pci; do
	find "$IR" -name "$(echo "$m" | sed "s/_/[-_]/g").ko*" | grep -q . || die "$m is not in the initramfs"
done
cpio -it --quiet <"$R/boot/intel-ucode.img" | grep -q GenuineIntel.bin || die "no Intel microcode to put first"

# Early microcode has to come first, uncompressed. ZFSBootMenu passes the kernel one initrd, so a
# separate file in /boot would never be loaded. Nothing else reads these once they're in.
cat "$R/boot/intel-ucode.img" "$R/boot/amd-ucode.img" "$R/boot/initramfs-lts.new" >"$R/boot/initramfs-lts"
rm -rf "$IR" "$R/boot/initramfs-lts.new" "$R/boot/intel-ucode.img" "$R/boot/amd-ucode.img"

echo "== removing build-only packages"
# After this, nothing on the box can install or change software outside the update path.
for pkg in $BUILD_ONLY; do
	apk --root "$R" --no-cache info -L "$pkg" | grep -v 'contains:' | while read -r f; do
		if [ -n "$f" ] && { [ -f "$R/$f" ] || [ -L "$R/$f" ]; }; then rm -f "$R/$f"; fi
	done
done
# Mkinitfs's features, and the package database, which would describe packages no longer here.
rm -rf "$R/etc/mkinitfs" "$R/usr/share/mkinitfs" "$R/var/cache/apk" "$R/etc/apk" "$R/lib/apk" "$R/usr/lib/apk" "$R/var/lib/apk"
# Hidden under the log dataset, and it holds the time of this build.
rm -f "$R/var/log/apk.log"

echo "== what the kernel doesn't need twice"
# /boot's System.map and config are read by nothing on the box. zfs and spl are already in the
# initramfs, and have to be: the root is on them. Their second copy is a third of /lib/modules.
rm -f "$R"/boot/System.map* "$R"/boot/config-*
# The installer needs them, and it isn't booting from a dataset, so they go aside for it.
tar -C "$R/lib/modules/$KVER" --numeric-owner --sort=name --format=gnu --mtime="@$EPOCH" -cf "$OUT/rootfs-$VERSION.zfs-modules.tar" extra
rm -rf "$R/lib/modules/$KVER/extra"
chroot "$R" /sbin/depmod "$KVER"

echo "== checks"
# Every program the core's flags name is in the image.
# Another branch may leave some out on purpose, in its helpers.absent (A-603, A-1699).
absent=
[ "$FILES" = "$IMAGE" ] || [ ! -f "$FILES/helpers.absent" ] || absent=$FILES/helpers.absent
sh "$HERE/check-helpers.sh" "$R" "$IMAGE/.." $absent || die "the image lacks a program the core runs: see above"
[ ! -e "$R/sbin/apk" ] && [ ! -e "$R/sbin/mkinitfs" ] || die "build-only files remain"
# Every shell script the overlay ships parses. A script with a stray carriage return or a missing
# fi boots as "started" nowhere and says nothing: fw-early lost /run's noexec this way in a lab pass.
# Every script, and each must be executable too.
bad=$(fw_parse_scripts "$R") || die "$bad does not parse as a shell script"
for f in $(fw_scripts "$R"); do
	[ -x "$f" ] || die "$f is a script and is not executable"
done
# A wrong owner on these is a security bug that nothing else would notice
for d in "$R" "$R/etc" "$R/usr" "$R/usr/sbin" "$R/etc/init.d" "$R/etc/ssh" "$R/usr/libexec" "$R/usr/libexec/flintwall" "$R/usr/libexec/flintwall/flint-auth"; do
	[ "$(stat -c %u "$d")" = 0 ] || die "$d is not owned by root"
	[ -z "$(find "$d" -maxdepth 0 -perm /022)" ] || die "$d is writable by others than root, which sshd refuses for its keys command"
done
[ "$(stat -c "%a %u %g" "$R/usr/libexec/flintwall/flint-auth")" = "4755 0 0" ] || die "flint-auth is not setuid root"
for s in sysinit boot default shutdown; do
	for d in unbound bird keepalived usbmuxd; do
		[ ! -e "$R/etc/runlevels/$s/$d" ] || die "$d's own service is in a runlevel"
	done
done
# Every program can still find its libraries, after removing the build-only packages' files.
broken=$(find "$R/bin" "$R/sbin" "$R/usr/bin" "$R/usr/sbin" -type f -perm -u+x -exec sh -c '
	for f; do
		[ "$(head -c 4 "$f" | tail -c 3)" = ELF ] || continue
		chroot "$0" /lib/ld-musl-x86_64.so.1 --list "${f#"$0"}" 2>&1 | grep -E "not found|Error" | sed "s|^|$f: |"
	done' "$R" {} +)
[ -z "$broken" ] || die "programs with missing libraries:
$broken"
# The installer's tar is BusyBox, which keeps modes but not xattrs. Nothing may rely on them.
command -v getcap >/dev/null || die "getcap is not installed (libcap-utils), so the capability check cannot run"
caps=$(getcap -r "$R" 2>/dev/null || true)
[ -z "$caps" ] || die "files with capabilities, which a BusyBox tar would lose: $caps"
echo "== sizes"
{
	echo "version $VERSION"
	echo "kernel $KVER"
	echo "packages $(wc -l <"$OUT/rootfs-$VERSION.packages")"
	echo "total_bytes $(du -sb "$R" | cut -f1)"
	echo "lib_modules_bytes $(du -sb "$R/lib/modules" | cut -f1)"
	echo "module_files $(find "$R/lib/modules" -name '*.ko*' | wc -l)"
	echo "docs_bytes $([ -d "$R/usr/share/flintwall/docs" ] && du -sb "$R/usr/share/flintwall/docs" | cut -f1 || echo 0)"
	echo "boot_bytes $(du -sb "$R/boot" | cut -f1)"
	echo "vmlinuz_bytes $(stat -c %s "$R/boot/vmlinuz-lts")"
	echo "initramfs_bytes $(stat -c %s "$R/boot/initramfs-lts")"
	for b in usr/sbin/fw-platform usr/sbin/fw-update usr/sbin/flintwalld usr/sbin/flintwall-logd usr/bin/flint usr/libexec/flintwall/flint-auth usr/libexec/flintwall/flintwall-hook usr/libexec/flintwall/flintwall-kea-hook usr/libexec/flintwall/flintwall-web usr/libexec/flintwall/fw-notify usr/libexec/flintwall/fw-addon-run usr/libexec/flintwall/flintwall-connlog; do echo "${b##*/}_bytes $(stat -c %s "$R/$b")"; done
} | tee "$OUT/rootfs-$VERSION.sizes"
. "$FILES/budget.conf"
total=$(sed -n 's/^total_bytes //p' "$OUT/rootfs-$VERSION.sizes")
[ "$total" -le "$BOOT_ENVIRONMENT_MAX_BYTES" ] || die "the boot environment is $total bytes, and the budget is $BOOT_ENVIRONMENT_MAX_BYTES"

echo "== packing"
# Fixed order, owners and clamped times, so two builds can match. The Go binaries carry their own
# build id, and don't change unless their source does.
tar -C "$R" --numeric-owner --sort=name --format=gnu --mtime="@$EPOCH" -cf "$OUT/rootfs-$VERSION.tar" .
ls -l "$OUT/rootfs-$VERSION.tar"
sha256sum "$OUT/rootfs-$VERSION.tar" | tee "$OUT/rootfs-$VERSION.sha256"

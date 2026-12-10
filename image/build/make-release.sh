#!/bin/sh
# Packs a built boot environment into a signed release file: the "Sign" step of the pipeline in
# docs/spec/09-updates.md. It reads what the build measured, adds image/release.conf, and has
# fw-release check the lot as a manifest before signing it.
#
#   VERSION=1.1.0 OUT=<dir> RELEASE_KEY=<secret key file> FW_RELEASE=<fw-release> sh make-release.sh
#
# A release refuses to build when the image's shipped key list (image/update/keys) is empty, since no box
# could then install it without an operator adding a key. ALLOW_EMPTY_TRUST=1 allows it, with a
# warning, for lab and private builds. TRUST_KEYS and TRUST_CHAIN name other files, for tests.
#
# Optional: BUILD_BRANCH (as build-rootfs.sh had), ZBM_INCLUDE=1 to carry this build's boot menu, which
# then replaces the box's at commit, NOTES=<file>, KEYCHAIN=<statements file>, COUNTER and CHANNEL to
# override release.conf, and RELEASE_FIELDS=<file> with key=value lines that replace any above, which
# is how the lab makes broken releases (A-349). The security floor is the image's own, which
# build-rootfs.sh took from release.conf or SECURITY_FLOOR.
#
# Output: $OUT/flintwall-$VERSION-x86_64.fwi. The secret key never leaves the machine it's on, and the
# script refuses one another user can read.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=$HERE/..
. "$IMAGE/platform.conf"
: "${VERSION:?set VERSION}"
: "${OUT:?set OUT}"
: "${RELEASE_KEY:?set RELEASE_KEY to the signing key's secret file}"
FW_RELEASE=${FW_RELEASE:-$OUT/fw-release}
BRANCH=${BUILD_BRANCH:-$ALPINE_BRANCH}
. "$HERE/epoch-lib.sh"
EPOCH=$(build_epoch "$HERE") || exit 1

die() {
	echo "make-release: $*" >&2
	exit 1
}

. "$HERE/trust-lib.sh"
check_trust_root "${TRUST_KEYS:-$IMAGE/update/keys}" "${TRUST_CHAIN:-$IMAGE/update/keychain}" || exit 1

[ -f "$OUT/rootfs-$VERSION.tar" ] || die "no $OUT/rootfs-$VERSION.tar: run build-rootfs.sh first"
[ -f "$OUT/zfsbootmenu.efi" ] || die "no $OUT/zfsbootmenu.efi: run make-zbm.sh first"
case "$(stat -c %a "$RELEASE_KEY")" in
600 | 400) ;;
*) die "$RELEASE_KEY can be read by others: chmod 600 it" ;;
esac

# What the build recorded inside the image.
img() { tar -xOf "$OUT/rootfs-$VERSION.tar" ./usr/share/flintwall/manifest | sed -n "s/^$1=//p"; }
eol=$(awk -v b="$BRANCH" '$1 == b { print $2 }' "$IMAGE/branches/support.conf")
[ -n "$eol" ] || die "no support date for $BRANCH in image/branches/support.conf"
lockfile=$IMAGE/packages.lock
[ "$BRANCH" = "$ALPINE_BRANCH" ] || lockfile=$IMAGE/branches/$BRANCH/packages.lock

fields=$(mktemp)
trap 'rm -f "$fields"' EXIT
{
	echo "product=flintwall"
	echo "arch=x86_64"
	echo "version=$VERSION"
	echo "released=$(date -u -d "@$EPOCH" +%Y-%m-%dT%H:%M:%SZ)"
	echo "alpine=$BRANCH"
	echo "alpine-eol=${eol}T00:00:00Z"
	echo "kernel=$(img kernel)"
	echo "zfs=$(img zfs)"
	echo "schema=$(img schema)"
	echo "zbm-version=$ZBM_VERSION"
	# The OpenZFS inside our menu, which upstream's v3.1.0 is built with (m10-audit.md).
	echo "zbm-zfs=${ZBM_ZFS:-2.4.0}"
	[ "${ZBM_INCLUDE:-0}" = 1 ] || echo "zbm-sha256=$(sha256sum "$OUT/zfsbootmenu.efi" | cut -d' ' -f1)"
	echo "lockfile-sha256=$(sha256sum "$lockfile" | cut -d' ' -f1)"
	echo "build-commit=$(img commit)"
	grep -v '^#' "$IMAGE/release.conf" | grep -v '^security-floor=' | grep '=.' || true
	# The image's own floor, so the signed manifest and the image never differ (A-810). fw-release
	# refuses one above this version, or at it on anything but a security release.
	floor=$(img security-floor)
	[ -z "$floor" ] || echo "security-floor=$floor"
	[ -z "${COUNTER:-}" ] || echo "counter=$COUNTER"
	[ -z "${CHANNEL:-}" ] || echo "channel=$CHANNEL"
	[ -z "${RELEASE_FIELDS:-}" ] || cat "$RELEASE_FIELDS"
} | awk -F= '{ last[$1] = $0; if (!($1 in seen)) { seen[$1] = 1; order[++n] = $1 } } END { for (i = 1; i <= n; i++) print last[order[i]] }' >"$fields"

set -- -fields "$fields" -rootfs "$OUT/rootfs-$VERSION.tar" -key "$RELEASE_KEY" -epoch "$EPOCH" -o "$OUT/flintwall-$VERSION-x86_64.fwi"
[ "${ZBM_INCLUDE:-0}" != 1 ] || set -- "$@" -zbm "$OUT/zfsbootmenu.efi"
[ -z "${NOTES:-}" ] || set -- "$@" -notes "$NOTES"
[ -z "${KEYCHAIN:-}" ] || set -- "$@" -keychain "$KEYCHAIN"
rm -f "$OUT/flintwall-$VERSION-x86_64.fwi"
"$FW_RELEASE" pack "$@"
sha256sum "$OUT/flintwall-$VERSION-x86_64.fwi" | tee "$OUT/flintwall-$VERSION-x86_64.fwi.sha256"

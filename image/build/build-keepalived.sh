#!/bin/sh
# Builds keepalived the way D-78 says: Alpine edge's community/keepalived recipe, through abuild, on
# the image's Alpine release, at the newest upstream release, with nftables, iptables, IPVS and SNMP
# left out, so keepalived can't write a firewall rule whatever its config says. JSON stays in, as
# Alpine builds it (--enable-json), for the Later heard-from status. Run on the builder, as root (it builds
# as fwbuild) or as a user in the abuild group with a signing key (abuild-keygen -a -n). Writes the
# .apk files to OUT, and OUT/repo, the repository build-rootfs.sh installs it from (OURS).
#
#   OUT=/root/m12/out/keepalived APORTS_REF=<commit of aports, default the pinned one> sh image/build/build-keepalived.sh
#
# There is no PKGVER override: a release the pins do not cover has a tarball nothing vouches for. To move
# to another release, pin a newer recipe (supply.pins) after reading its diff.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${OUT:?set OUT}
# Pinned by commit; supply.pins holds the hashes of what is fetched from it (A-890).
APORTS_REF=${APORTS_REF:-ad6be0faa8ca2707e8b32faeb95b24d2f70aedee}
. "$here/image/build/supply-lib.sh"
PINS=$here/image/build/supply.pins
# As root, as the OS tests' builder runs it, the build runs as fwbuild (supply_as_build_user), as
# build-libnfct.sh's does.
if [ "$(id -u)" = 0 ]; then
	supply_as_build_user "$0" "$OUT" APORTS_REF
	exit 0
fi
# A fixed path, not mktemp's: the build's debug info records the source directory and the linker's
# build-id covers it, so two builders' binaries differed in the build-id and the debug link's checksum, 24
# bytes, and nothing else (BUILD-REPRO-1). One build at a time runs here, as this user.
work=${TMPDIR:-/tmp}/fw-build-keepalived.$(id -u)
rm -rf "$work"
mkdir -m 700 "$work"
trap 'rm -rf "$work"' EXIT

echo "--- recipe: aports $APORTS_REF community/keepalived"
wget -q -O "$work/APKBUILD" "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/community/keepalived/APKBUILD"
supply_verify "$PINS" keepalived "$work" APKBUILD
pkgname=$(sed -n 's/^pkgname=//p' "$work/APKBUILD")
# Sources may be written $pkgname.initd or ${pkgname}.confd, so allow $ and braces, then expand pkgname.
for f in $(sed -n 's/^[[:space:]]*\([A-Za-z0-9._${}-]*\.\(patch\|initd\|confd\|post-upgrade\|post-install\|pre-upgrade\|pre-install\)\)$/\1/p' "$work/APKBUILD"); do
	f=$(printf '%s' "$f" | sed -e "s/\${pkgname}/$pkgname/g" -e "s/\$pkgname/$pkgname/g")
	wget -q -O "$work/$f" "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/community/keepalived/$f"
	supply_verify "$PINS" keepalived "$work" "$f"
done
# And the install scripts the recipe names on its install= line, which the loop above can't see:
# without them abuild stops with "install script keepalived.post-upgrade is missing" (A-1699).
for f in $(sed -n 's/^install="\(.*\)"$/\1/p' "$work/APKBUILD" | sed -e "s/\${pkgname}/$pkgname/g" -e "s/\$pkgname/$pkgname/g"); do
	wget -q -O "$work/$f" "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$APORTS_REF/community/keepalived/$f"
	supply_verify "$PINS" keepalived "$work" "$f"
done
# abuild signs with the builder's key, and the index check needs its public half trusted.
for k in "$HOME"/.abuild/*.rsa.pub; do
	[ -e "$k" ] && [ ! -e "/etc/apk/keys/$(basename "$k")" ] && { cp "$k" /etc/apk/keys/ 2>/dev/null || sudo cp "$k" /etc/apk/keys/; }
done
echo "recipe's version: $(sed -n 's/^pkgver=//p' "$work/APKBUILD")"

# D-78: no firewall backends, no IPVS, no SNMP. The flags go after the recipe's own, so they win,
# and the libraries they'd need come out of makedepends, so a configure that still finds one fails
# loudly rather than linking it.
sed -i -e 's/\(\.\/configure\|--prefix=\/usr\)/\1 --disable-nftables --disable-iptables --disable-lvs --disable-snmp --disable-dbus/' \
	-e 's/ libnftnl-dev//; s/ libmnl-dev//; s/ iptables-dev//; s/ ipset-dev//; s/ net-snmp-dev//; s/ libnl3-dev/ libnl3-dev/' \
	"$work/APKBUILD"
grep -q -- '--disable-nftables' "$work/APKBUILD" || { echo "couldn't put the configure flags in: the recipe's configure line has changed"; exit 1; }
pkgrel=$(sed -n 's/^pkgrel=//p' "$work/APKBUILD")
sed -i "s/^pkgrel=.*/pkgrel=$((pkgrel + 100))/" "$work/APKBUILD"

cd "$work"
# The recipe's own sha512sums stay as pinned: keepalived adds no source file of ours.
abuild -F -r -P "$work/repo"
mkdir -p "$OUT"
find "$work/repo" -name 'keepalived-*.apk' -exec cp {} "$OUT/" \;
# And as a repository build-rootfs.sh takes as OURS, beside build-libnfct.sh's (A-1699).
supply_publish_repo "$work/repo" "$OUT"
echo "--- built"
ls -l "$OUT"
grep -A30 '^sha512sums=' APKBUILD > "$OUT/sha512sums"
# The proof: the binary's own account of what it was built with. No NFTABLES, IPTABLES, LVS or SNMP.
mkdir -p "$work/x" && for a in "$OUT"/keepalived-[0-9]*.apk; do tar -xzf "$a" -C "$work/x" 2>/dev/null; done
"$work/x/usr/sbin/keepalived" --version 2>&1 | tee "$OUT/version.txt"
if grep -i 'build options' -A3 "$OUT/version.txt" | grep -qwE 'NFTABLES|IPTABLES|LVS|SNMP|SNMP_VRRP|DBUS'; then
	echo "keepalived was built with a firewall, IPVS or SNMP option: see version.txt"
	exit 1
fi

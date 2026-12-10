#!/bin/sh
# The releases test 15 installs, made on the builder from one built boot environment: the good one,
# carrying the security floor 1.0.5, an older one above that floor and one below it (A-810), broken ones whose faults come from their files alone (A-349), and copies
# of the good one changed after signing. Signed with the lab's key, which never leaves the builder
# (A-604), and a second key no box trusts.
#
#   GOOD=1.1.0 OUT=/root/m1/out sh build-tests/make-update-releases.sh
#
# Needs $OUT/rootfs-$GOOD.tar and $OUT/zfsbootmenu.efi from the build, $BIN/fw-release, and the lab
# key at $LAB_KEY. Writes everything to $OUT/releases.
set -eu

: "${GOOD:?set GOOD, the version built}"
: "${OUT:?set OUT}"
BUILD_DIR=${BUILD_DIR:-/root/m1}
BIN=${BIN:-$BUILD_DIR/bin}
LAB_KEY=${LAB_KEY:-/root/flintwall-lab-release.key}
OTHER_KEY=${OTHER_KEY:-/root/flintwall-other-release.key}
R=$OUT/releases
# The time the build stamped into the rootfs (never 1970), unless SOURCE_DATE_EPOCH is set.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
	SOURCE_DATE_EPOCH=$(date -d "$(tar -tvf "$OUT/rootfs-$GOOD.tar" --full-time ./etc/fstab | awk '{ print $4 "T" $5 }')" +%s)
fi
EPOCH=$SOURCE_DATE_EPOCH
cd "$BUILD_DIR"
mkdir -p "$R"
# A copy from Windows can arrive without its execute bit (round 5).
chmod 755 "$BIN/fw-release"

[ -f "$LAB_KEY" ] || "$BIN/fw-release" keygen "$LAB_KEY" "$LAB_KEY.pub"
[ -f "$OTHER_KEY" ] || "$BIN/fw-release" keygen "$OTHER_KEY" "$OTHER_KEY.pub"
cp "$LAB_KEY.pub" "$R/lab.pub"
cp "$OTHER_KEY.pub" "$R/other.pub"
# The key list fw-release index checks each release against, as a box would: the lab key for the testing channel
# (the test trusts it on the boxes with trust-key, as an index key too).
printf 'key=%s roles=image,index channels=testing name=lab
' "$(sed -n 2p "$LAB_KEY.pub")" >"$R/lab.keys"
# The fw-update every image of this build carries, so tests 15 and 16 can tell a box installed from
# an older image (round 9).
sha256sum "$BIN/fw-update" | cut -d' ' -f1 >"$R/fw-update.sha256"

release() {
	# version, counter, key, extra env...
	v=$1 c=$2 k=$3
	shift 3
	env VERSION="$v" OUT="$OUT" RELEASE_KEY="$k" FW_RELEASE="$BIN/fw-release" COUNTER="$c" ALLOW_EMPTY_TRUST=1 SOURCE_DATE_EPOCH="$EPOCH" "$@" sh image/build/make-release.sh >/dev/null
	mv "$OUT/flintwall-$v-x86_64.fwi" "$R/"
	rm -f "$OUT/flintwall-$v-x86_64.fwi.sha256"
}

# A broken copy of the good boot environment: unpacked, changed by the shell given, packed the same way.
broken() {
	name=$1 change=$2
	v=1.1.1-$name
	d=$(mktemp -d)
	tar -C "$d" -xpf "$OUT/rootfs-$GOOD.tar"
	(cd "$d" && sh -c "$change")
	tar -C "$d" --numeric-owner --sort=name --format=gnu --mtime="@$EPOCH" -cf "$OUT/rootfs-$v.tar" .
	rm -rf "$d"
	release "$v" 2 "$LAB_KEY"
	rm -f "$OUT/rootfs-$v.tar"
	echo "made $v"
}

# The good release carries no floor, as every test image doesn't: test 16 goes back from it to the
# v3.23 image, and a floor would refuse that (A-810). Test 15 commits a second copy of it, -floor,
# carrying the floor 1.0.5, as a release after the security release 1.0.5 would: a box that commits
# it refuses anything older than 1.0.5. 1.0.9 is an ordinary downgrade, above the floor, and 1.0.4 is
# below it. Each older one has a higher counter than the good one, which decides nothing now. The
# image inside each carries no floor of its own: the signed manifest's raises it.
release "$GOOD" 2 "$LAB_KEY"
mv "$R/flintwall-$GOOD-x86_64.fwi" "$R/flintwall-$GOOD-x86_64.fwi.plain"
floor=$(mktemp)
echo "security-floor=1.0.5" >"$floor"
release "$GOOD" 2 "$LAB_KEY" RELEASE_FIELDS="$floor"
rm -f "$floor"
mv "$R/flintwall-$GOOD-x86_64.fwi" "$R/flintwall-$GOOD-floor-x86_64.fwi"
mv "$R/flintwall-$GOOD-x86_64.fwi.plain" "$R/flintwall-$GOOD-x86_64.fwi"
for v in 1.0.9 1.0.4; do
	cp "$OUT/rootfs-$GOOD.tar" "$OUT/rootfs-$v.tar"
	release "$v" 3 "$LAB_KEY"
	rm -f "$OUT/rootfs-$v.tar"
done

broken nocore 'mv usr/sbin/flintwalld usr/sbin/flintwalld.real
printf "#!/bin/sh\n[ \"\$1\" = migrate ] && exec /usr/sbin/flintwalld.real \"\$@\"\necho a test release whose core exits >&2\nexit 1\n" >usr/sbin/flintwalld
chmod 755 usr/sbin/flintwalld'
broken badmigrate 'mv usr/sbin/flintwalld usr/sbin/flintwalld.real
printf "#!/bin/sh\nif [ \"\$1\" = migrate ]; then echo \"migrate: revision 1: E-TEST /system/identity singleton name: a test release that cannot migrate\"; exit 1; fi\nexec /usr/sbin/flintwalld.real \"\$@\"\n" >usr/sbin/flintwalld
chmod 755 usr/sbin/flintwalld'
broken panic 'truncate -s 1M boot/initramfs-lts'
broken hang 'rm -f usr/sbin/init
printf "#!/bin/sh\necho a test release that hangs in early boot >/dev/console\nexec sleep 2147483647\n" >usr/sbin/init
chmod 755 usr/sbin/init'
broken checkhang 'mv usr/sbin/fw-update usr/sbin/fw-update.real
printf "#!/bin/sh\n[ \"\$1\" = trial ] && exec sleep 2147483647\nexec /usr/sbin/fw-update.real \"\$@\"\n" >usr/sbin/fw-update
chmod 755 usr/sbin/fw-update'
broken nokernel 'rm -f boot/vmlinuz-lts'

# Changed after signing, each in one place.
good=$R/flintwall-$GOOD-x86_64.fwi
size=$(stat -c %s "$good")
flip() {
	cp "$good" "$R/bad-$1.fwi"
	b=$(dd if="$good" bs=1 skip="$2" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
	printf "$(printf '\\%03o' $(((b + 1) % 256)))" | dd of="$R/bad-$1.fwi" bs=1 seek="$2" conv=notrunc 2>/dev/null
}
flip payload $((size - 5))
flip manifest $((67600 + 10))
flip slot $((16 + 20))
flip magic 0
cp "$good" "$R/bad-format2.fwi"
printf '\002' | dd of="$R/bad-format2.fwi" bs=1 seek=9 conv=notrunc 2>/dev/null
head -c $((size - 1000)) "$good" >"$R/bad-truncated.fwi"
cp "$OUT/rootfs-$GOOD.tar" "$OUT/rootfs-1.1.2.tar"
release 1.1.2 2 "$OTHER_KEY"
rm -f "$OUT/rootfs-1.1.2.tar"
mv "$R/flintwall-1.1.2-x86_64.fwi" "$R/bad-wrongkey.fwi"
cp "$OUT/rootfs-$GOOD.tar" "$OUT/rootfs-1.1.3.tar"
release 1.1.3 2 "$LAB_KEY" CHANNEL=stable
rm -f "$OUT/rootfs-1.1.3.tar"
mv "$R/flintwall-1.1.3-x86_64.fwi" "$R/bad-stable.fwi"
for f in "$R"/bad-*.fwi; do cmp -s "$f" "$good" && { echo "$f is the same as the good file" >&2; exit 1; }; done
# The indexes the mirror tests (45, 47) serve, each in a directory of its own with the file it offers: index/
# offers the good release and index-bad/ the one whose kernel panics. Signed by the lab key, which the
# test trusts as an index key too (trust-key ... -index). Version 1 for the good one and 2 for the bad, issued now, so they last 14 days.
for d in index index-bad; do
	rm -rf "$R/$d"
	mkdir -p "$R/$d"
done
"$BIN/fw-release" index -version 1 -key "$LAB_KEY" -keys "$R/lab.keys" -o "$R/index" "$R/flintwall-$GOOD-x86_64.fwi"
cp "$R/flintwall-$GOOD-x86_64.fwi" "$R/index/"
# Version 2: a box keeps the highest index version it has seen and refuses a lower or equal one that differs (A-1351),
# so the second index a pair test points a box at (test 47's revert) must be above the first. Test 45 serves it alone.
"$BIN/fw-release" index -version 2 -key "$LAB_KEY" -keys "$R/lab.keys" -o "$R/index-bad" "$R/flintwall-1.1.1-panic-x86_64.fwi"
cp "$R/flintwall-1.1.1-panic-x86_64.fwi" "$R/index-bad/"
ls -l "$R"

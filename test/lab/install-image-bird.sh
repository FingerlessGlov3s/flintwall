#!/usr/bin/env bash
# Installs the image's own BIRD, the package image/build/build-bird.sh makes (3.4.0, our patches and upstream's
# fixes, -r1nn), on lab VMs in place of the Alpine package they came with, so a BIRD lab pass says something
# about the BIRD the box ships (LAB-BIRD-VERSION-1).
#
#   BUILDER=root@<builder> VMS="root@<vm> ..." SSH=/c/Windows/System32/OpenSSH/ssh.exe \
#     SCP="/c/Windows/System32/OpenSSH/scp.exe -O" bash test/lab/install-image-bird.sh
#
# Run it from Git Bash on the build machine, from the source tree whose BIRD is wanted. The builder's
# build-ours.sh keeps its builds in OURS (default /root/m1/ours) with a hash of what each was made from
# (OURS/bird/inputs). This script works out the same hash from this tree: when the builder's matches, that build is
# taken as it is; when it doesn't (or BUILD=1), the tree's build-bird.sh, supply-lib.sh, supply.pins and BIRD
# patches are copied to the builder (LABDIR, default /root/lab-bird) and built there, into LABDIR/ours, which is
# not the OS tests' directory. Then on each VM: the builder's signing key goes into /etc/apk/keys, the repository
# into /root/image-bird/repo, and apk installs bird and bird-openrc from it by exact version. It checks the
# package's checksum on the VM against the builder's, and that `bird --version` and a parse of a minimal config
# say the version. Idempotent. Undo: `apk add bird=<the Alpine version>` on the VM, or roll it back.
#
# Variables: BUILDER, VMS (required), SSH (default ssh), SCP (default scp), OURS, LABDIR, BUILD (1 forces a build).
set -eu

: "${BUILDER:?set BUILDER=root@<builder>}"
: "${VMS:?set VMS=\"root@<vm> ...\"}"
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
OURS=${OURS:-/root/m1/ours}
LABDIR=${LABDIR:-/root/lab-bird}
BUILD=${BUILD:-0}
here=$(cd "$(dirname "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# The same inputs build-ours.sh hashes, read from git's index so the hash doesn't depend on the checkout's line endings.
inputs=$({
	for f in image/build/build-bird.sh image/build/supply-lib.sh image/build/supply.pins; do git -C "$here" show ":$f"; done
	for f in $(git -C "$here" ls-files image/patches/bird | LC_ALL=C sort); do git -C "$here" show ":$f"; done
} | sha256sum | cut -c1-64)
[ -z "$(git -C "$here" status --porcelain -- image/build/build-bird.sh image/build/supply-lib.sh image/build/supply.pins image/patches/bird)" ] ||
	{ echo "the BIRD build inputs have uncommitted changes: commit them first, so the hash says what was built"; exit 1; }
want=$(sed -n 's/^grep -q .\^pkgver=\([0-9.]*\)\$.*/\1/p' "$here/image/build/build-bird.sh")
[ -n "$want" ] || { echo "can't read the pkgver guard in build-bird.sh"; exit 1; }
echo "== this tree's BIRD: $want, inputs $inputs"

have=$($SSH -o BatchMode=yes "$BUILDER" "cat $OURS/bird/inputs 2>/dev/null || true")
repo=$OURS/bird/repo
if [ "$BUILD" = 1 ] || [ "$have" != "$inputs" ] || ! $SSH -o BatchMode=yes "$BUILDER" "test -f $repo/x86_64/APKINDEX.tar.gz"; then
	echo "== building on the builder in $LABDIR (its OS-test build is from other inputs: '${have:-none}')"
	$SSH -o BatchMode=yes "$BUILDER" "rm -rf $LABDIR/src && mkdir -p $LABDIR/src/image/build $LABDIR/src/image/patches/bird"
	for f in image/build/build-bird.sh image/build/supply-lib.sh image/build/supply.pins; do
		git -C "$here" show ":$f" >"$tmp/$(basename "$f")"
		$SCP "$tmp/$(basename "$f")" "$BUILDER:$LABDIR/src/$f" >/dev/null
	done
	for f in $(git -C "$here" ls-files image/patches/bird); do
		git -C "$here" show ":$f" >"$tmp/$(basename "$f")"
		$SCP "$tmp/$(basename "$f")" "$BUILDER:$LABDIR/src/$f" >/dev/null
	done
	$SSH -o BatchMode=yes "$BUILDER" "rm -rf $LABDIR/ours/bird && OUT=$LABDIR/ours/bird sh $LABDIR/src/image/build/build-bird.sh >$LABDIR/build.log 2>&1 && echo $inputs >$LABDIR/ours/bird/inputs" ||
		{ echo "the build failed: see $LABDIR/build.log on the builder"; exit 1; }
	repo=$LABDIR/ours/bird/repo
fi

apk=$($SSH -o BatchMode=yes "$BUILDER" "ls $repo/x86_64/ | grep -E '^bird-$want-r1[0-9][0-9]\\.apk\$'")
[ -n "$apk" ] || { echo "no bird-$want-r1nn.apk in $repo on the builder"; exit 1; }
ver=${apk#bird-}
ver=${ver%.apk}
sum=$($SSH -o BatchMode=yes "$BUILDER" "sha256sum $repo/x86_64/$apk" | cut -c1-64)
echo "== package $apk, sha256 $sum"
mkdir -p "$tmp/repo/x86_64" "$tmp/keys"
for f in APKINDEX.tar.gz "$apk" "bird-openrc-$ver.apk"; do
	$SCP "$BUILDER:$repo/x86_64/$f" "$tmp/repo/x86_64/$f" >/dev/null
done
# The builder's public signing key (build-bird.sh signs the index with it); the private half stays there.
key=$($SSH -o BatchMode=yes "$BUILDER" "ls /etc/apk/keys/ | grep '^fwbuild-.*\\.rsa\\.pub\$' | head -1")
[ -n "$key" ] || { echo "no fwbuild-*.rsa.pub in the builder's /etc/apk/keys"; exit 1; }
$SCP "$BUILDER:/etc/apk/keys/$key" "$tmp/keys/$key" >/dev/null

for vm in $VMS; do
	echo "== $vm"
	$SSH -o BatchMode=yes "$vm" "rm -rf /root/image-bird && mkdir -p /root/image-bird/repo/x86_64"
	$SCP "$tmp/repo/x86_64/"* "$vm:/root/image-bird/repo/x86_64/" >/dev/null
	$SCP "$tmp/keys/$key" "$vm:/etc/apk/keys/$key" >/dev/null
	$SSH -o BatchMode=yes "$vm" sh -eu <<EOF
test "\$(sha256sum /root/image-bird/repo/x86_64/$apk | cut -c1-64)" = "$sum" || { echo "the copy's checksum differs"; exit 1; }
# A running BIRD keeps the old binary: the lab's tests start their own, so nothing is restarted here.
apk add --no-progress --repository /root/image-bird/repo "bird=$ver" "bird-openrc=$ver" >/dev/null
apk info -v 2>/dev/null | grep -E '^bird-'
bird --version 2>&1 | tee /root/image-bird/version
grep -qx "BIRD version $want" /root/image-bird/version || { echo "bird --version is not $want"; exit 1; }
printf 'router id 192.0.2.1;\nprotocol device {}\n' >/root/image-bird/min.conf
bird -p -c /root/image-bird/min.conf && echo "parse: ok"
echo "$ver $sum" >/root/image-bird/installed
EOF
done
echo "== done: bird $ver on $VMS"

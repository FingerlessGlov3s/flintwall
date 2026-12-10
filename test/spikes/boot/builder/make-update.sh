#!/bin/sh
# Turns a rootfs tar into a signed update file. In the real pipeline the key isn't on this machine.
#
#   VERSION=1.1.0 sh make-update.sh
#
# Output: /root/out/flintwall-$VERSION.fwi
set -eu

: "${VERSION:?set VERSION}"
OUT=/root/out
start=$(date +%s)
fwimage=$OUT/fwimage
"$fwimage" pack "$OUT/release.key" "$VERSION" "$OUT/rootfs-$VERSION.tar" "$OUT/flintwall-$VERSION.fwi"
echo "sign_seconds=$(($(date +%s) - start))"
ls -l "$OUT/flintwall-$VERSION.fwi"

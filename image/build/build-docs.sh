#!/bin/sh
# Builds the docs site the image carries (A-4373): the site/ folder, with Hugo and Pagefind at exactly the versions in
# site/tools.pins, under the base /docs/<version>/ the box serves it at, with every text file also kept compressed
# (.gz, .br) as the interface's files are, so the web process sends them as they are. Runs on the builder.
#
#   VERSION=1.0.0 OUT=<dir> sh build-docs.sh        writes $OUT/docs-$VERSION/
#
# The tools come from the builder's PATH when they are the pinned versions, else from the URLs in site/tools.pins, and
# only when the SHA-256 there matches (the same rule as the rest of the build's downloads: supply-lib.sh), into
# DOCS_TOOLS (default /var/cache/fw-docs-tools). Nothing else is fetched. The build fails closed: a different tool
# version, a missing file, a page the box's own policy would refuse (an inline script or style, a load from another
# host) or an address from the root of the host stops it. The same bytes come out every time: both tools are
# deterministic given the order of the files they are shown (see the search index below), files are compressed with no
# name or time in them, and every file's time is the build's. Needs root and GNU tar, for that index (fails closed
# without them: there is no unprivileged mode, as one would make a different index and look the same).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=$HERE/..
SITE=${SITE:-$IMAGE/../site}
: "${VERSION:?set VERSION, such as 1.0.0}"
: "${OUT:?set OUT to the output directory}"
DEST=$OUT/docs-$VERSION
. "$HERE/supply-lib.sh"
. "$SITE/tools.pins"
die() { supply_die "docs: $*"; }
case "$VERSION" in
*[!A-Za-z0-9._+-]* | "" | [!A-Za-z0-9]*) die "VERSION $VERSION is not a name the box serves its docs under" ;;
esac
# The search index is built on a tmpfs, in sorted order (below), which needs root and GNU tar. Not optional: an
# index built another way is a different index, and nothing in the output would say so.
[ "$(id -u)" = 0 ] || die "needs root (run as root, or with sudo): the search index is built on a tmpfs, as the file system's own order changes it"
tar --version 2>/dev/null | grep -q 'GNU tar' || die "needs GNU tar (--sort=name) for the search index's order (setup-builder.sh installs it; on Alpine: apk add tar)"
command -v mount >/dev/null 2>&1 || die "mount is not installed"
for t in brotli gzip find sort sha256sum; do
	command -v "$t" >/dev/null 2>&1 || die "$t is not installed (setup-builder.sh installs brotli)"
done

TOOLS=${DOCS_TOOLS:-/var/cache/fw-docs-tools}
case $(uname -m) in
x86_64) ARCH=AMD64 ;;
aarch64) ARCH=ARM64 ;;
*) die "no pinned Hugo and Pagefind for $(uname -m)" ;;
esac

fetch() { # url file
	if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"; else wget -q -O "$2" "$1"; fi
}
# get_tool NAME PINNED-VERSION ARG-FOR-VERSION CHECK-STRING URL SHA256 BINARY-IN-ARCHIVE
get_tool() {
	_n=$1 _v=$2
	if command -v "$_n" >/dev/null 2>&1 && case "$("$_n" "$3" 2>&1)" in *"$4"*) true ;; *) false ;; esac; then return 0; fi
	_d=$TOOLS/$_n-$_v-$ARCH
	if [ ! -x "$_d/$_n" ]; then
		mkdir -p "$TOOLS"
		_t=$(mktemp -d "$TOOLS/dl.XXXXXX")
		fetch "$5" "$_t/pkg.tar.gz" || die "could not fetch $5"
		supply_expect "$_t/pkg.tar.gz" "$6" "$_n $_v"
		mkdir -p "$_t/x"
		tar -xzf "$_t/pkg.tar.gz" -C "$_t/x"
		[ -f "$_t/x/$7" ] || die "$_n's archive has no $7"
		rm -rf "$_d"
		mkdir -p "$_d"
		install -m 0755 "$_t/x/$7" "$_d/$_n"
		rm -rf "$_t"
	fi
	PATH=$_d:$PATH
	export PATH
	case "$("$_n" "$3" 2>&1)" in *"$4"*) ;; *) die "$_n must be $_v (tools.pins)" ;; esac
}
eval "HUGO_URL=\$HUGO_LINUX_${ARCH}_URL HUGO_SUM=\$HUGO_LINUX_${ARCH}_SHA256 PF_URL=\$PAGEFIND_LINUX_${ARCH}_URL PF_SUM=\$PAGEFIND_LINUX_${ARCH}_SHA256"
get_tool hugo "$HUGO_VERSION" version "v$HUGO_VERSION" "$HUGO_URL" "$HUGO_SUM" hugo
get_tool pagefind "$PAGEFIND_VERSION" --version "$PAGEFIND_VERSION" "$PF_URL" "$PF_SUM" pagefind

EPOCH=${SOURCE_DATE_EPOCH:?set SOURCE_DATE_EPOCH: a file's time is the build's}
W=$(mktemp -d)
# (|| true: set -e is on inside the trap too, and the tmpfs is normally unmounted by then.)
trap 'umount "$W/idx" 2>/dev/null || true; rm -rf "$W"' EXIT
# A copy, so the build writes nothing into the tree it was given (Hugo makes resources/ and a lock file).
mkdir -p "$W/site"
(cd "$SITE" && tar -cf - --exclude=public --exclude=resources --exclude=.hugo_build.lock .) | tar -xf - -C "$W/site"
HUGO_PARAMS_VERSION=$VERSION hugo --source "$W/site" --destination "$W/out" --baseURL "/docs/$VERSION/" --minify --panicOnWarning --quiet
# The search index's order. Pagefind lays its index out in an order that follows the file system's listing of the HTML
# files, and has no option to sort. Not observed: Pagefind's own reads were never traced, so "it follows the
# directory listing" is the explanation that fits the results, not a measurement. The results: two builders made
# different indexes from one commit (26 index chunks and pf_meta differed, the rest of the site was the same), and a
# build on ext4 images made with different hash seeds, and on a tmpfs, gave other results, while a fixed order gave
# one. ext4 lists by a hash seeded per file system; a tmpfs by creation order, which Hugo's parallel writes make racy.
# So the site is copied, in sorted order, to a tmpfs made here, and indexed there. test/ci/docs-fs-repro.sh builds on
# file systems with different orders and fails if the results differ.
# docs-index-order: begin (test/ci/docs-fs-repro.sh removes this block to make its control)
mkdir -p "$W/idx"
mount -t tmpfs -o size=1g tmpfs "$W/idx" || die "can't mount a tmpfs for the search index"
(cd "$W/out" && tar --sort=name --format=gnu -cf - .) | tar -xf - -C "$W/idx"
pagefind --site "$W/idx" --quiet >/dev/null
rm -rf "$W/out/pagefind"
cp -a "$W/idx/pagefind" "$W/out/pagefind"
umount "$W/idx"
# docs-index-order: end
[ -f "$W/out/index.html" ] && [ -f "$W/out/pagefind/pagefind-entry.json" ] || die "the build made no site or no search index"

# What the box does not serve or the site does not use: the host-root files, and the indexer's other front ends (the
# site's search page uses the component UI alone).
rm -f "$W/out/robots.txt" "$W/out/sitemap.xml"
rm -f "$W/out/pagefind/pagefind-ui.js" "$W/out/pagefind/pagefind-ui.css" "$W/out/pagefind/pagefind-modular-ui.js" \
	"$W/out/pagefind/pagefind-modular-ui.css" "$W/out/pagefind/pagefind-highlight.js"

# The box's own policy, held at build: default-src 'self', so no inline script, no style element or attribute, no
# event handler, nothing loaded from another host. (A link a reader follows may leave.) test/repo/docsbox_test.go
# holds the same rules over the site as built from the repo.
inline=$(find "$W/out" -name '*.html' -exec grep -h -o -E -i '<script[^>]*>' {} + | grep -v -E '[[:space:]]src=' || true)
[ -z "$inline" ] || die "an inline script: $inline"
bad=$(find "$W/out" -name '*.html' -exec grep -l -E -i '<style|[[:space:]]style=|[[:space:]]on[a-z]+=|[[:space:]](src|action)=["'"'"']?(https?:)?//|<link[^>]*[[:space:]]href=["'"'"']?(https?:)?//|javascript:' {} + || true)
[ -z "$bad" ] || die "pages the box's policy would refuse: $bad"
# Every address on a page is under the base.
off=$(find "$W/out" -name '*.html' -exec grep -l -E '(href|src)=["'"'"']?/[^d/]' {} + || true)
[ -z "$off" ] || die "pages with an address from the root of the host: $off"

# Compressed copies of the text files, kept only when smaller. gzip -n and brotli carry no name or time.
find "$W/out" -type f \( -name '*.html' -o -name '*.css' -o -name '*.js' -o -name '*.svg' -o -name '*.json' -o -name '*.txt' -o -name '*.wasm' -o -name '*.pagefind' \) | LC_ALL=C sort | while read -r f; do
	size=$(stat -c %s "$f")
	[ "$size" -ge 256 ] || continue
	gzip -9 -n -c "$f" >"$f.gz"
	brotli -q 11 -c "$f" >"$f.br"
	for z in "$f.gz" "$f.br"; do
		[ "$(stat -c %s "$z")" -lt "$size" ] || rm -f "$z"
	done
done
# A page is a sixth of its size compressed, and the tree of every page is the same list again: the text files are kept as
# their copies alone, and the web process unpacks one for a client that takes no coding (internal/web/bundle.go). A file
# with no gzip copy (too small, or already compressed: the index's own files) stays as it is.
find "$W/out" -name '*.gz' | while read -r z; do rm -f "${z%.gz}"; done
find "$W/out" -exec touch -h -d "@$EPOCH" {} +
chmod -R u=rwX,go=rX "$W/out"

rm -rf "$DEST"
mkdir -p "$OUT"
mv "$W/out" "$DEST"
echo "docs: $(find "$DEST" -type f | wc -l) files, $(du -sb "$DEST" | cut -f1) bytes, built for $VERSION"

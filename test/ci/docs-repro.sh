#!/bin/sh
# Builds the docs site (image/build/build-docs.sh) several times, under each of the settings given, and
# writes, for each build, a list of every file's SHA-256 and one hash of the list, so that two builds, in
# this run or on another machine, can be compared. A spike's tool (REL-BUILD-1): the search index
# Pagefind writes was not the same on two builders.
#
#   sh test/ci/docs-repro.sh <output directory> <times> [name=setting ...]
#
# A setting is an environment assignment for the build, such as "single=RAYON_NUM_THREADS=1"; "default" is
# always run first, with none. Needs hugo and pagefind (or the network, for the pinned ones), brotli, gzip.
set -eu
REPO=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${1:?output directory}
TIMES=${2:?how many builds of each}
shift 2
mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
export VERSION=0.1.0 SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git -C "$REPO" log -1 --format=%ct)}
export DOCS_TOOLS=${DOCS_TOOLS:-$OUT/tools}
build() { # name assignment n
	d=$OUT/work-$1-$3
	rm -rf "$d"
	mkdir -p "$d"
	if [ -n "$2" ]; then env "$2" OUT="$d" sh "$REPO/image/build/build-docs.sh" >"$d.log" 2>&1; else OUT="$d" sh "$REPO/image/build/build-docs.sh" >"$d.log" 2>&1; fi || {
		cat "$d.log"
		exit 1
	}
	(cd "$d/docs-$VERSION" && find . -type f | LC_ALL=C sort | xargs sha256sum) >"$OUT/$1-$3.files"
	sha256sum <"$OUT/$1-$3.files" | cut -d' ' -f1 >"$OUT/$1-$3.hash"
	echo "$1 #$3: $(cut -c1-16 "$OUT/$1-$3.hash")  ($(wc -l <"$OUT/$1-$3.files") files)"
	rm -rf "$d"
}
n=1
while [ "$n" -le "$TIMES" ]; do
	build default "" "$n"
	for s in "$@"; do build "${s%%=*}" "${s#*=}" "$n"; done
	n=$((n + 1))
done
for t in "$DOCS_TOOLS"/pagefind-*/pagefind; do "$t" --help 2>&1 | head -80 >"$OUT/pagefind-help.txt" || true; done

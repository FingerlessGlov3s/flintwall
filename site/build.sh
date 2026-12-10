#!/bin/sh
# Builds the docs site into site/public with its search index. Needs hugo and pagefind on PATH at
# exactly the versions in tools.pins, and Go (for the generator's up-to-date check).
#
#   sh site/build.sh          check the generated reference, build, index
#
# Fails closed: a missing tool, a different version or a stale reference stops the build.
set -eu
SITE=$(cd "$(dirname "$0")" && pwd)
REPO=$(dirname "$SITE")
. "$SITE/tools.pins"

want() { # tool, pinned version, what the tool reports
	case "$3" in
	*"$2"*) ;;
	*) echo "build.sh: $1 must be $2 (tools.pins), found: $3" >&2; exit 1 ;;
	esac
}
command -v hugo >/dev/null 2>&1 || { echo "build.sh: hugo $HUGO_VERSION is not on PATH" >&2; exit 1; }
command -v pagefind >/dev/null 2>&1 || { echo "build.sh: pagefind $PAGEFIND_VERSION is not on PATH" >&2; exit 1; }
want hugo "v$HUGO_VERSION" "$(hugo version)"
want pagefind "$PAGEFIND_VERSION" "$(pagefind --version)"

# The reference must be what the schema generates now.
go -C "$REPO" run ./cmd/fw-docgen -check

rm -rf "$SITE/public"
hugo --source "$SITE" --destination "$SITE/public" --minify --panicOnWarning
pagefind --site "$SITE/public"
echo "built $SITE/public"

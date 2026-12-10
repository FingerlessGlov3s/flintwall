#!/bin/sh
# Every version Flintwall pins, beside the newest upstream has, and any pin this list doesn't know.
# Read-only: it changes nothing in the repo. Needs curl, tar, awk; uses go and cargo if they're there.
#
#   sh scripts/deps-check.sh             # everything
#   sh scripts/deps-check.sh --offline   # the pins and the sweep, no network
#
# A row marked "<<" has a newer upstream; " ~" differs but upstream is older (we build ahead of it). Each row's fix is in this skill's SKILL.md, by its area letter.
set -u
REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel) || exit 1
OFFLINE=0
[ "${1:-}" = --offline ] && OFFLINE=1
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
PATH=$PATH:$HOME/.cargo/bin

fetch() { [ "$OFFLINE" = 0 ] && curl -fsSL -m 60 "$1" 2>/dev/null; }
conf() { sed -n "s/^$1=//p" "$REPO/$2" | head -1; }
# The default a build script gives a variable: FOO=${FOO:-value}
default() { sed -n "s/^$1=\${$1:-\([^}]*\)}.*/\1/p" "$REPO/$2" | head -1; }
# True when $2 is a newer version than $1 (sort -V), ignoring a leading v and an Alpine -rN.
newer() {
	a=$(echo "$1" | sed 's/^v//; s/-r[0-9]*$//')
	b=$(echo "$2" | sed 's/^v//; s/-r[0-9]*$//')
	[ "$a" != "$b" ] && [ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | tail -1)" = "$b" ]
}
row() {
	flag=""
	[ -n "$3" ] && [ "$3" != "?" ] && newer "$2" "$3" && flag="<<"
	[ -z "$flag" ] && [ -n "$3" ] && [ "$3" != "?" ] && [ "$2" != "$3" ] && flag=" ~"
	printf '%-3s %-34s %-26s %-26s %s\n' "$flag" "$1" "$2" "${3:-?}" "$4"
}
head1() { printf '\n== %s\n' "$1"; printf '%-3s %-34s %-26s %-26s %s\n' "" "what" "pinned" "upstream" "where"; }
aports_ver() { fetch "https://gitlab.alpinelinux.org/alpine/aports/-/raw/$1/$2/APKBUILD" | sed -n 's/^pkgver=//p' | head -1; }
gh_tag() { fetch "https://api.github.com/repos/$1/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -1; }
apkindex() { # branch repo -> TMP/idx-branch-repo, "name version" per line
	out=$TMP/idx-$1-$2
	[ -f "$out" ] && return 0
	fetch "https://dl-cdn.alpinelinux.org/alpine/$1/$2/x86_64/APKINDEX.tar.gz" >"$TMP/i.tgz" || { : >"$out"; return 1; }
	tar -xzf "$TMP/i.tgz" -O APKINDEX 2>/dev/null | awk '/^P:/{p=substr($0,3)} /^V:/{print p, substr($0,3)}' >"$out"
}
idx_ver() { awk -v n="$3" '$1==n{print $2; exit}' "$TMP/idx-$1-$2" 2>/dev/null; }

BRANCH=$(conf ALPINE_BRANCH image/platform.conf)
STABLE=${BRANCH#v}-stable

# --- A. Alpine release, and support dates
head1 "A. Alpine release"
REL=$(fetch https://alpinelinux.org/releases.json | tr ',{' '\n\n' | grep -oE '"(rel_branch|eol_date)": *"[^"]*"' | tr -d '" ' |
	awk -F: '$1=="rel_branch"{if(b!="")print b, e; b=$2; e=""} $1=="eol_date"{if(e=="")e=$2} END{print b, e}')
LATEST=$(echo "$REL" | awk '$1 ~ /^v[0-9]/{print $1; exit}')
row "ALPINE_BRANCH" "$BRANCH" "${LATEST:-?}" "image/platform.conf"
grep -v '^#' "$REPO/image/branches/support.conf" | while read -r b d; do
	[ -n "$b" ] || continue
	row "support end $b" "$d" "$(echo "$REL" | awk -v b="$b" '$1==b{print $2}')" "image/branches/support.conf"
done
for d in "$REPO"/image/branches/v*/; do
	b=$(basename "$d")
	echo "    other branch built for tests: $b (image/branches/$b)"
done

# --- B/C. The kernel and Alpine's packages, per branch lockfile
head1 "B. Kernel"
apkindex "$BRANCH" main
apkindex edge main
row "linux-lts ($BRANCH)" "$(sed -n 's/^linux-lts-//p' "$REPO/image/packages.lock")" "$(idx_ver "$BRANCH" main linux-lts)" "image/packages.lock"
row "linux-lts (edge: next series?)" "$(sed -n 's/^linux-lts-//p' "$REPO/image/packages.lock" | cut -d. -f1-2)" "$(idx_ver edge main linux-lts | cut -d. -f1-2)" "Alpine edge"
LT=$(fetch https://www.kernel.org/releases.json | awk -F'"' '/"moniker"/{m=$4} /"version"/{if(m=="longterm")printf "%s ", $4}')
echo "    kernel.org longterm: ${LT:-?}"
row "zfs" "$(sed -n 's/^zfs-\([0-9]\)/\1/p' "$REPO/image/packages.lock")" "$(idx_ver "$BRANCH" main zfs)" "image/packages.lock; pool-compat in image/release.conf"
row "pool-compat" "$(conf pool-compat image/release.conf)" "?" "image/release.conf (moves only on purpose)"

head1 "C. Alpine packages: lockfile against the branch's index"
lockdiff() { # lockfile branch
	apkindex "$2" main
	apkindex "$2" community
	n=0
	total=0
	while read -r line; do
		[ -n "$line" ] || continue
		total=$((total + 1))
		name=$(echo "$line" | sed 's/-[^-]*-r[0-9]*$//')
		have=${line#"$name"-}
		want=$(idx_ver "$2" main "$name")
		[ -n "$want" ] || want=$(idx_ver "$2" community "$name")
		# Ours are released as r100 and up (A-774): only a newer upstream version matters.
		case "$have" in *-r1[0-9][0-9]) [ "${have%-r*}" = "${want%-r*}" ] && continue ;; esac
		if [ "$have" != "$want" ]; then
			n=$((n + 1))
			printf '%-3s %-34s %-26s %-26s %s\n' "<<" "$name" "$have" "${want:-gone from $2}" "$1"
		fi
	done <"$REPO/$1"
	echo "    $1: $n of $total differ from $2's index"
}
if [ "$OFFLINE" = 1 ]; then
	echo "    (offline: skipped)"
else
	lockdiff image/packages.lock "$BRANCH"
	for d in "$REPO"/image/branches/v*/; do
		b=$(basename "$d")
		lockdiff "image/branches/$b/packages.lock" "$b"
	done
fi

# --- D. What we build ourselves
head1 "D. Our own builds"
BIRD_GUARD=$(sed -n "s/.*'^pkgver=\([0-9.]*\)\$'.*/\1/p" "$REPO/image/build/build-bird.sh" | head -1)
row "bird (recipe on master)" "$BIRD_GUARD" "$(aports_ver master community/bird)" "image/build/build-bird.sh, image/patches/bird"
row "bird (recipe on $STABLE)" "$BIRD_GUARD" "$(aports_ver "$STABLE" community/bird)" "image/build/build-bird.sh"
echo "    bird upstream fixes taken by commit: $(default COMMITS image/build/build-bird.sh)"
KA_REF=$(default APORTS_REF image/build/build-keepalived.sh)
row "keepalived" "$(aports_ver "$KA_REF" community/keepalived)" "$(aports_ver "$STABLE" community/keepalived)" "aports $(echo "$KA_REF" | cut -c1-10) (build-keepalived.sh)"
NFCT_GUARD=$(sed -n "s/.*'^pkgver=\([0-9.]*\)\$'.*/\1/p" "$REPO/image/build/build-libnfct.sh" | head -1)
row "libnetfilter_conntrack" "$NFCT_GUARD" "$(aports_ver "$STABLE" main/libnetfilter_conntrack)" "build-libnfct.sh, image/patches/libnetfilter_conntrack"
CRUN=$(default CRUN_VERSION image/build/build-container-component.sh)
row "crun (upstream release)" "$CRUN" "$(gh_tag containers/crun)" "image/build/build-container-component.sh"
CRUN_REF=$(default APORTS_REF image/build/build-container-component.sh)
row "crun (pinned recipe)" "$CRUN" "$(aports_ver "$CRUN_REF" community/crun)" "aports $(echo "$CRUN_REF" | cut -c1-10), pinned in supply.pins"
row "crun (recipe on $STABLE)" "$CRUN" "$(aports_ver "$STABLE" community/crun)" "move the pin when these differ (see SKILL.md)"
row "ZFSBootMenu" "$(conf ZBM_VERSION image/platform.conf)" "$(gh_tag zbm-dev/zfsbootmenu)" "image/platform.conf (+ two SHA-256 pins, the container digest)"
echo "    aports refs: bird/keepalived $(default APORTS_REF image/build/build-bird.sh | cut -c1-10), libnfct $(default APORTS_REF image/build/build-libnfct.sh | cut -c1-10) (dates in image/build/supply.pins)"

# --- E. Go
head1 "E. Go"
row "toolchain" "$(sed -n 's/^toolchain go//p' "$REPO/go.mod")" "$(fetch 'https://go.dev/VERSION?m=text' | head -1 | sed 's/^go//')" "go.mod"
row "go directive" "$(sed -n 's/^go //p' "$REPO/go.mod")" "?" "go.mod (language version; raise on purpose)"
row "go-l2tp (third_party copy)" "$(sed -n 's/.*katalix\/go-l2tp \(v[0-9.]*\)$/\1/p' "$REPO/go.mod" | head -1)" "$(fetch https://api.github.com/repos/katalix/go-l2tp/tags | sed -n 's/.*"name": *"\(v[^"]*\)".*/\1/p' | sort -V | tail -1)" "third_party/go-l2tp, PATCHES.md"
if [ "$OFFLINE" = 0 ] && command -v go >/dev/null 2>&1; then
	go -C "$REPO" list -mod=mod -m -u -f '{{if .Update}}{{if not .Indirect}}<<  {{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}{{end}}' all 2>"$TMP/go.err" | grep . || echo "    direct modules: all current"
	ind=$(go -C "$REPO" list -mod=mod -m -u -f '{{if and .Indirect .Update}}x{{end}}' all 2>/dev/null | grep -c x)
	echo "    indirect modules with an update: $ind"
else
	echo "    (go not on PATH or offline: modules not checked)"
fi

# --- F. Rust
head1 "F. Rust"
row "rust-version" "$(sed -n 's/^rust-version = "\(.*\)"/\1/p' "$REPO/rust/Cargo.toml")" "$(fetch https://static.rust-lang.org/dist/channel-rust-stable.toml | awk '/^\[pkg.rustc\]/{f=1;next} f&&/^version/{gsub(/"/,"");print $3;exit}')" "rust/Cargo.toml"
if [ "$OFFLINE" = 0 ] && command -v cargo >/dev/null 2>&1; then
	cargo update --dry-run --manifest-path "$REPO/rust/Cargo.toml" 2>&1 | grep -E '^ *(Updating|Adding|Removing|Downgrading) ' | grep -v 'crates.io index' | sed 's/^ */<<  /' || echo "    crates: Cargo.lock is current"
else
	echo "    (cargo not found or offline: crates not checked)"
fi

# --- H. The docs site's tools
head1 "H. Docs site tools"
row "hugo" "$(. "$REPO/site/tools.pins"; echo "$HUGO_VERSION")" "$(gh_tag gohugoio/hugo | sed 's/^v//')" "site/tools.pins (+ URL and SHA-256 for each arch)"
row "pagefind" "$(. "$REPO/site/tools.pins"; echo "$PAGEFIND_VERSION")" "$(gh_tag Pagefind/pagefind | sed 's/^v//')" "site/tools.pins (+ URL and SHA-256 for each arch)"

# --- I. The web UI (npm) and the MCP conformance module
head1 "I. Web UI and test modules"
if [ "$OFFLINE" = 0 ] && command -v npm >/dev/null 2>&1; then
	# Exact pins in package.json, so "wanted" is the pin and "latest" is what the registry has.
	npm --prefix "$REPO/ui" outdated --json 2>/dev/null | node -e '
		let s = ""; process.stdin.on("data", (d) => (s += d)).on("end", () => {
			const o = s.trim() ? JSON.parse(s) : {};
			for (const [n, v] of Object.entries(o)) if (v.wanted !== v.latest) console.log(`${n} ${v.wanted} ${v.latest}`);
		});' | while read -r n c l; do printf '%-3s %-34s %-26s %-26s %s\n' "<<" "ui: $n" "$c" "$l" "ui/package.json"; done
	echo "    ui: npm outdated done (a row above is a newer release; node itself: engines in ui/package.json)"
else
	echo "    (npm not on PATH or offline: ui packages not checked)"
fi
row "node (engines)" "$(sed -n 's/.*"node": *"\([^"]*\)".*/\1/p' "$REPO/ui/package.json")" "?" "ui/package.json, .github/workflows/ci.yml"
if [ "$OFFLINE" = 0 ] && command -v go >/dev/null 2>&1; then
	go -C "$REPO/test/mcpconform" list -mod=mod -m -u -f '{{if .Update}}{{if not .Indirect}}<<  mcpconform: {{.Path}} {{.Version}} -> {{.Update.Version}}{{end}}{{end}}' all 2>/dev/null | grep . || echo "    test/mcpconform direct modules: all current"
fi

# --- G. The sweep: pins this script doesn't know about
head1 "G. Pins this skill doesn't list"
# Known: the pins above; run-all.sh only reads rust-version; lib.sh's IMG_VERSION is Flintwall's own
# version; test/spikes are frozen records of a past result, never updated; this script and the two
# tests below only mention a pin's name in a pattern or a comment (they hold no version), so they are left out.
KNOWN='^(go\.mod|rust/Cargo\.toml|rust/(connlog|logd)/Cargo\.toml|third_party/go-l2tp/go\.mod|image/platform\.conf|image/release\.conf|image/build/(build-bird|build-keepalived|build-libnfct|build-container-component|make-zbm|supply-lib)\.sh|image/build/supply\.pins|site/tools\.pins|image/build/build-docs\.sh|test/mcpconform/go\.mod|ui/package\.json|test/os/run-all\.sh|test/os/lib\.sh|test/spikes/.*|scripts/deps-check\.sh|test/image/supply-test\.sh|test/lab/renames-v3\.sh)$'
git -C "$REPO" ls-files | grep -vE '^(vendor|docs)/|/evidence/|\.md$' >"$TMP/files"
found=$(cd "$REPO" && grep -lE '^[A-Z_]*(_VERSION|_REF|_SHA256)=|_VERSION=\$\{|APORTS_REF|^pkgver=|rust-version *=|^toolchain go|releases/download/' $(cat "$TMP/files") 2>/dev/null | grep -vE "$KNOWN")
manifests=$(grep -E '(^|/)(go\.mod|Cargo\.toml|package\.json|requirements[^/]*\.txt|pyproject\.toml|Dockerfile|Containerfile|rust-toolchain(\.toml)?)$' "$TMP/files" | grep -vE "$KNOWN")
if [ -z "$found$manifests" ]; then
	echo "    none: every pin found is one this skill covers"
else
	for f in $found $manifests; do echo "<<  $f   (add it to SKILL.md and to KNOWN here, or say why not)"; done
fi

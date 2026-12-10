# Sourced by the package build scripts and make-zbm.sh. What they download is compared with a pin in
# the repo before it is used, and a mismatch stops the build (A-890). Nothing here
# recomputes a hash from a download and then trusts the result: that is what `abuild checksum` did.

supply_die() {
	echo "supply: $*" >&2
	exit 1
}

# supply_expect FILE SHA256 WHAT: FILE's SHA-256 must be SHA256, and SHA256 must be a real hash.
supply_expect() {
	case "$2" in
	*[!0-9a-f]* | "") supply_die "no usable pin for $3 ('$2')" ;;
	esac
	[ "${#2}" -eq 64 ] || supply_die "no usable pin for $3 ('$2')"
	[ -f "$1" ] || supply_die "$3: $1 isn't there"
	got=$(sha256sum "$1" | cut -d' ' -f1)
	[ "$got" = "$2" ] || supply_die "$3 is $got, not the pinned $2: refusing to build from it"
}

# supply_verify PINS PREFIX DIR FILE...: each FILE in DIR must match the line "<sha256>  PREFIX/FILE"
# in PINS. A file with no pin fails, as does a pins file with no lines.
supply_verify() {
	_pins=$1 _prefix=$2 _dir=$3
	shift 3
	[ -s "$_pins" ] || supply_die "$_pins is empty or missing"
	for _f in "$@"; do
		_want=$(awk -v n="$_prefix/$_f" '$2 == n { print $1 }' "$_pins")
		[ -n "$_want" ] || supply_die "$_prefix/$_f has no pin in $_pins: fetched, not trusted"
		[ "$(printf '%s\n' "$_want" | wc -l)" -eq 1 ] || supply_die "$_prefix/$_f has more than one pin in $_pins"
		supply_expect "$_dir/$_f" "$_want" "$_prefix/$_f"
		echo "pinned: $_prefix/$_f"
	done
}

# supply_append_sums APKBUILD FILE...: adds a sha512sums line for each of our own files (patches the
# recipe doesn't know) before the closing quote. The recipe's own lines, the upstream tarball's
# among them, are left exactly as the pinned recipe has them.
supply_append_sums() {
	_apk=$1
	shift
	_lines=""
	for _f in "$@"; do
		_lines="$_lines$(sha512sum "$_f" | cut -d' ' -f1)  $(basename "$_f")
"
	done
	grep -q '^sha512sums="$' "$_apk" || supply_die "$_apk has no sha512sums block to add to"
	awk -v add="$_lines" '
		/^sha512sums="$/ { ins = 1; print; next }
		ins && /^"$/ { printf "%s", add; ins = 0 }
		{ print }
	' "$_apk" >"$_apk.new" && mv "$_apk.new" "$_apk"
}

# supply_as_build_user SCRIPT OUT NAME...: run as root, builds again as fwbuild, an unprivileged user in
# the abuild group with a signing key of its own that apk trusts, and copies its OUT back to OUT. abuild
# wants a user, and some recipes' own tests hang as root (libnetfilter_conntrack's test_filter, the lab
# 2026-11-12). Each NAME is a variable passed through to the build, such as APORTS_REF. The script,
# this file, the pins and image/patches go to a directory fwbuild owns, so the build reads only them.
supply_as_build_user() {
	_script=$1 _out=$2
	shift 2
	command -v abuild-keygen >/dev/null 2>&1 || supply_die "abuild isn't installed here: run image/build/setup-builder.sh (apk add alpine-sdk)"
	id fwbuild >/dev/null 2>&1 || adduser -D fwbuild
	addgroup fwbuild abuild 2>/dev/null || true
	su fwbuild -s /bin/sh -c 'ls ~/.abuild/*.rsa >/dev/null 2>&1 || abuild-keygen -a -n >/dev/null'
	for _k in /home/fwbuild/.abuild/*.rsa.pub; do cp "$_k" /etc/apk/keys/; done
	_here=$(cd "$(dirname "$_script")/../.." && pwd)
	_tmp=$(mktemp -d)
	mkdir -p "$_tmp/src/image/build" "$_tmp/out"
	cp "$_script" "$_here/image/build/supply-lib.sh" "$_here/image/build/supply.pins" "$_tmp/src/image/build/"
	cp -r "$_here/image/patches" "$_tmp/src/image/"
	chown -R fwbuild "$_tmp"
	_env="OUT='$_tmp/out'"
	for _n in "$@"; do
		eval "_v=\${$_n:-}"
		case $_v in *"'"*) rm -rf "$_tmp"; supply_die "$_n has a quote in it" ;; esac
		[ -z "$_v" ] || _env="$_env $_n='$_v'"
	done
	if ! su fwbuild -s /bin/sh -c "$_env sh '$_tmp/src/image/build/$(basename "$_script")'"; then
		rm -rf "$_tmp"
		supply_die "the build as fwbuild failed: see above"
	fi
	mkdir -p "$_out"
	cp -r "$_tmp/out/." "$_out/"
	rm -rf "$_tmp"
}

# supply_publish_repo ABUILD_REPO OUT: abuild's packages and its signed index, as a repository
# build-rootfs.sh takes in OURS: OUT/repo/x86_64 with the public key that signed it in OUT/repo.
supply_publish_repo() {
	_arch=$(find "$1" -name APKINDEX.tar.gz -exec dirname {} \; | head -n 1)
	[ -n "$_arch" ] || supply_die "abuild made no index in $1"
	mkdir -p "$2/repo/x86_64"
	cp "$_arch"/*.apk "$_arch"/APKINDEX.tar.gz "$2/repo/x86_64/"
	cp "$HOME"/.abuild/*.rsa.pub "$2/repo/"
}

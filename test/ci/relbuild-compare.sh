#!/bin/sh
# Compares the hashes two image builds wrote (test/ci/vm-build-guest.sh's hashes.txt, "<sha256>  <name>"), byte
# for byte: every name must be in both, with the same hash, and each of the build's outputs must be there at
# all, so a build that made less than the other can't read as "the same":
#
#   out/zfsbootmenu.efi, the root file system's tar, its ZFS-module tar, its package list and its lock,
#   the installer EFI file, the ISO, the USB image, the update file (.fwi), and the 16 files of bin/
#   (the Go and Rust programs, and the go-version, rust-version and schema-version files beside them).
#
# The update file is signed, and the two builds sign with one throwaway key (Ed25519 signs the same bytes to
# the same signature), so it is compared whole. hashes.txt also has "<name>.unsigned", the hash of the file
# without its signature blocks: when the update file is the only difference and the unsigned content is the
# same, that is said, so a signature that varied is told apart from a build that did.
#
# Prints a table; exits 1 if any differ or are missing, or if either file has no entries.
#
#   sh test/ci/relbuild-compare.sh <hashes of build A> <hashes of build B>
set -eu
A=${1:?hashes of build A}
B=${2:?hashes of build B}
for f in "$A" "$B"; do
	[ -f "$f" ] && [ "$(grep -c '^[0-9a-f]\{64\}  ' "$f")" -gt 0 ] || {
		echo "relbuild-compare: $f has no hashes" >&2
		exit 1
	}
done
# One per line: a pattern for the name, and after a "!" one it must not match.
required='^out/zfsbootmenu[.]efi$
^out/rootfs-[^/]+[.]tar$!zfs-modules
^out/rootfs-[^/]+[.]zfs-modules[.]tar$
^out/rootfs-[^/]+[.]packages$
^out/rootfs-[^/]+[.]lock$
^out/flintwall-[^/]+-installer[.]efi$
^out/flintwall-[^/]+[.]iso$
^out/flintwall-[^/]+-usb[.]img$
^out/flintwall-[^/]+-x86_64[.]fwi$'
for p in flint flint-auth flintwall-connlog flintwall-hook flintwall-kea-hook flintwall-logd flintwall-web flintwalld \
	fw-addon-run fw-notify fw-platform fw-release fw-update go-version rust-version schema-version; do
	required="$required
^bin/$p\$"
done
REQUIRED="$required" awk '
	function valid(h) { return h ~ /^[0-9a-f]+$/ && length(h) == 64 }
	function isreq(k, spec,   p, re, ex) {
		p = index(spec, "!")
		if (p) { re = substr(spec, 1, p - 1); ex = substr(spec, p + 1) } else { re = spec; ex = "" }
		return k ~ re && (ex == "" || k !~ ex)
	}
	FNR == 1 { file++ }
	valid($1) {
		if (file == 1) { a[$2] = $1; order[++n] = $2; if ($2 ~ /[.]fwi$/) fwi = $2 } else b[$2] = $1
	}
	END {
		bad = 0; others = 0
		nreq = split(ENVIRON["REQUIRED"], req, "\n")
		for (r = 1; r <= nreq; r++) {
			ca = 0; cb = 0
			for (k in a) if (isreq(k, req[r])) ca++
			for (k in b) if (isreq(k, req[r])) cb++
			if (ca != 1 || cb != 1) { printf "REQUIRED      %s: %d in A, %d in B, wanted one in each\n", req[r], ca, cb; bad++; others++ }
		}
		for (i = 1; i <= n; i++) {
			k = order[i]
			if (!(k in b)) { printf "MISSING in B  %s\n", k; bad++; others++ }
			else if (a[k] != b[k]) {
				printf "DIFFERENT     %s\n  A %s\n  B %s\n", k, a[k], b[k]
				bad++
				if (k != fwi && k != fwi ".unsigned") others++
			} else printf "same          %s  %s\n", substr(a[k], 1, 16), k
		}
		for (k in b) if (!(k in a)) { printf "MISSING in A  %s\n", k; bad++; others++ }
		printf "%d of %d names differ or are missing\n", bad, n
		u = fwi ".unsigned"
		if (bad == 1 && others == 0 && fwi != "" && (fwi in b) && a[fwi] != b[fwi] && (u in a) && (u in b) && a[u] == b[u])
			print "NOTE: the update file differs only in its signature: its content without the signature blocks is the same"
		exit bad > 0
	}' "$A" "$B"

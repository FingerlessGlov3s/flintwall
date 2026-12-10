# check_trust_root <keys file> <keychain file>: a release image must ship a trust root (TRUSTROOT-1). A box trusts the keys in image/update/keys, and walks the key chain from them. With
# none, an image trusts only what an operator adds, so a release built that way could never be
# installed by anyone who hasn't done that. Refused unless ALLOW_EMPTY_TRUST=1, for lab and private
# builds, which warn instead. Returns 1 on a refusal.
check_trust_root() {
	_keys=$1
	_chain=$2
	_n=0
	if [ -f "$_keys" ]; then
		_n=$(grep -v '^[[:space:]]*#' "$_keys" | grep -c 'key=[^[:space:]]' || true)
	fi
	if [ "$_n" -gt 0 ]; then
		return 0
	fi
	_c=0
	[ -f "$_chain" ] && _c=$(grep -v '^[[:space:]]*#' "$_chain" | grep -c '[^[:space:]]' || true)
	if [ "${ALLOW_EMPTY_TRUST:-0}" = 1 ]; then
		echo "make-release: WARNING: $_keys lists no keys ($_c key-chain statements): this image trusts only operator keys. Allowed by ALLOW_EMPTY_TRUST=1; not for a public release." >&2
		return 0
	fi
	echo "make-release: $_keys lists no keys and $_chain adds none, so this image would trust no project key and no box could install it without an operator adding one. Add the project's key, or set ALLOW_EMPTY_TRUST=1 for a lab or private build." >&2
	return 1
}

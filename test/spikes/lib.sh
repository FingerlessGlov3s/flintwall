# Shared helpers. All namespaces start with fwt- and are removed on exit.
set -u

FAILED=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }

cleanup() {
	for ns in $(ip netns list | awk '{print $1}' | grep '^fwt-'); do
		ip netns pids "$ns" | xargs -r kill 2>/dev/null
		ip netns del "$ns"
	done
}
trap cleanup EXIT

in_fw() { ip netns exec fwt-fw "$@"; }

newns() {
	ip netns add "$1"
	ip -n "$1" link set lo up
	ip netns exec "$1" sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
}

# link <ns-a> <if-a> <addr-a/len> <ns-b> <if-b> <addr-b/len>
link() {
	ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
	ip -n "$1" addr add "$3" dev "$2"
	ip -n "$4" addr add "$6" dev "$5"
	ip -n "$1" link set "$2" up
	ip -n "$4" link set "$5" up
}

# Packets on a named counter in table inet t
packets() {
	in_fw nft list counter inet t "$1" | awk '/packets/ {print $2; exit}'
}

results() {
	if [ "$FAILED" -eq 0 ]; then echo "RESULT: all passed"; else echo "RESULT: FAILED"; fi
	exit "$FAILED"
}

# Loads a ruleset from stdin. Failing stops the test, as anything after it would be meaningless.
load_rules() {
	in_fw nft -f - || { echo "FATAL: ruleset did not load, no result"; exit 2; }
}

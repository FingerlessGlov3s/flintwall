# Shared helpers for the alias-speed tests. All namespaces start with fwa-, and only those are
# ever removed. Deliberately does not source ../lib.sh, whose cleanup takes fwt- namespaces.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:-$HERE/out}
mkdir -p "$OUT"
BIN=${BIN:-$HERE/aspd}
DATA=${DATA:-$HERE/data}
FWX="ip netns exec fwa-fw"

cleanup_fwa() {
	for ns in $(ip netns list | awk '{print $1}' | grep '^fwa-'); do
		ip netns pids "$ns" | xargs -r kill 2>/dev/null
		ip netns del "$ns"
	done
}
trap cleanup_fwa EXIT

in_fw() { ip netns exec fwa-fw "$@"; }

newns() {
	ip netns add "$1"
	ip -n "$1" link set lo up
	ip netns exec "$1" sysctl -qw net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0
}
link() { # ns-a if-a addr-a ns-b if-b addr-b
	ip link add "$2" netns "$1" type veth peer name "$5" netns "$4"
	ip -n "$1" addr add "$3" dev "$2"
	ip -n "$4" addr add "$6" dev "$5"
	ip -n "$1" link set "$2" up
	ip -n "$4" link set "$5" up
}
# fwa-client -- lan0 fwa-fw wan0 -- fwa-net
topology() {
	cleanup_fwa
	for ns in fwa-fw fwa-client fwa-net; do newns "$ns"; done
	in_fw sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1
	link fwa-fw lan0 10.1.0.1/24 fwa-client c0 10.1.0.2/24
	link fwa-fw wan0 10.2.0.1/24 fwa-net n0 10.2.0.2/24
	ip -n fwa-fw -6 addr add fd00:1::1/64 dev lan0 nodad
	ip -n fwa-fw -6 addr add fd00:2::1/64 dev wan0 nodad
	ip -n fwa-client -6 addr add fd00:1::2/64 dev c0 nodad
	ip -n fwa-net -6 addr add fd00:2::2/64 dev n0 nodad
	ip -n fwa-client route add default via 10.1.0.1
	ip -n fwa-net route add default via 10.2.0.1
	ip -n fwa-client -6 route add default via fd00:1::1
	ip -n fwa-net -6 route add default via fd00:2::1
}
# wall user sys rss_kb status of a command, into a file
tm() { # outfile cmd...
	_f=$1; shift
	/usr/bin/time -o "$_f" -f '%e %U %S %M %x' "$@"
}

# ---- the ruleset used for everything with traffic ----
# One lookup per packet. A packet found in the set goes to "matched", where a stay-out source is
# counted as a false block by the kernel itself, so that it can't be confused with queue loss.
rules() { # family [extra set options, e.g. "auto-merge;" or "size 1000000;"]
	_fam=$1; _opts=${2:-}
	if [ "$_fam" = 6 ]; then _t=ipv6_addr; _m="ip6 saddr"; else _t=ipv4_addr; _m="ip saddr"; fi
	in_fw nft -f - <<NFT
flush ruleset
table inet t {
	set big { type $_t; flags interval; $_opts }
	set stayout { type $_t; }
	counter hit { }
	counter falseblock { }
	counter passed { }
	chain matched {
		$_m @stayout counter name falseblock
		counter name hit
		drop
	}
	chain forward { type filter hook forward priority 0; policy accept;
		$_m @big jump matched
		counter name passed
	}
}
NFT
}
counter() { in_fw nft list counter inet t "$1" | awk '/packets/ {print $2; exit}'; }
gwmac() { ip -n fwa-fw -o link show lan0 | sed 's/.*link\/ether \([0-9a-f:]*\).*/\1/'; }
# Load the stay-out sources into their hash set
load_stayout() { # file
	[ -s "$1" ] || return 0
	{ echo "add element inet t stayout {"; sed 's/$/,/' "$1"; echo "}"; } >"$1.nft"
	in_fw nft -f "$1.nft"
}
# Next-generation list, rendered nft files and probe sources for a data set, once
prepare() { # name
	_d=$DATA/$1
	[ -f "$_d.next" ] || "$BIN" mutate -in "$_d" -out "$_d.next" -pct 1 >"$_d.mut"
	[ -f "$_d.replace.nft" ] || "$BIN" render -op replace -new "$_d.next" -out "$_d.replace.nft"
	[ -f "$_d.diff.nft" ] || "$BIN" render -op diff -old "$_d" -new "$_d.next" -out "$_d.diff.nft"
	[ -f "$_d.classes" ] || "$BIN" classes -old "$_d" -new "$_d.next" -out "$_d.classes" -stayout "$_d.stayout" -n 1000 >"$_d.cls"
}
# The command that takes the set from the current generation to the next one, as words on stdout.
# Genswap methods need the handle of the rule, so this runs after rules and the load.
method_cmd() { # method data-name family
	_d=$DATA/$2; _f=$3
	case "$1" in
	nft-replace) echo "nft -f $_d.replace.nft" ;;
	nft-diff) echo "nft -f $_d.diff.nft" ;;
	go-replace) echo "$BIN nl -op replace -new $_d.next -family $_f" ;;
	go-replace-desc) echo "$BIN nl -op replace -new $_d.next -family $_f -order desc" ;;
	go-replace-rand) echo "$BIN nl -op replace -new $_d.next -family $_f -order rand" ;;
	go-diff) echo "$BIN nl -op diff -old $_d -new $_d.next -family $_f" ;;
	go-difflive) echo "$BIN nl -op difflive -new $_d.next -family $_f" ;;
	raw-replace) echo "$BIN raw -op replace -new $_d.next -family $_f" ;;
	raw-diff) echo "$BIN raw -op diff -old $_d -new $_d.next -family $_f" ;;
	go-genswap) echo "$BIN nl -op genswap -set big -newset big2 -new $_d.next -family $_f" ;;
	go-twophase) echo "$BIN nl -op twophase -set big -newset big2 -new $_d.next -family $_f" ;;
	nft-genswap)
		_h=$(in_fw nft -a list chain inet t forward | awk '/@big/ {print $NF}')
		if [ "$_f" = 6 ]; then _t=ipv6_addr; _m="ip6 saddr"; else _t=ipv4_addr; _m="ip saddr"; fi
		{
			echo "add set inet t big2 { type $_t; flags interval; }"
			sed 's/element inet t big/element inet t big2/; /^flush/d' "$_d.replace.nft"
			echo "replace rule inet t forward handle $_h $_m @big2 jump matched"
			echo "delete set inet t big"
		} >"$_d.genswap.nft"
		echo "nft -f $_d.genswap.nft"
		;;
	*) echo "unknown-method" ;;
	esac
}

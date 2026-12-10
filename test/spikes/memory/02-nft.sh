#!/bin/sh
# Layer 2: a large ruleset and 400,000 alias entries, IPv4 and IPv6. Leaves them loaded.
#
# Elements are separated, so nothing merges: IPv4 /30s and IPv6 /64s, inside 10.0.0.0/8 and
# 2001:db8::/32. As in spike 06, an interval set holds a start and an end per element.
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/topo.sh"
TABLE=nft
need nft
TIME=/usr/bin/time
[ -x "$TIME" ] || { echo "FATAL: GNU time isn't installed"; exit 2; }

RULES=${RULES:-5000}
PAIRS=20
ELEMENTS=${ELEMENTS:-400000}
F=$RUN/nft

ct_topo
nft flush ruleset

v4elements() { # n, base offset
	awk -v n="$1" -v off="${2:-0}" 'BEGIN { for (i = off; i < n + off; i++) { x = i * 8; printf "10.%d.%d.%d/30,\n", int(x / 65536) % 256, int(x / 256) % 256, x % 256 } }'
}
v6elements() { # n, base offset. 2001:db8:a000::/36 gives 2^28 /64s
	awk -v n="$1" -v off="${2:-0}" 'BEGIN { for (i = off; i < n + off; i++) { x = i * 2; printf "2001:db8:a%03x:%x::/64,\n", int(x / 65536) % 4096, x % 65536 } }'
}

# The rules. Each pair chain has a mix of what compiled policy holds, and every rule has a counter.
{
	echo "table inet flintwall {"
	echo "  counter hit4 { }"
	echo "  counter hit6 { }"
	echo "  counter leak { }"
	echo "  set big4 { type ipv4_addr; flags interval; }"
	echo "  set big6 { type ipv6_addr; flags interval; }"
	echo "  set ports { type inet_service; elements = { 22, 53, 80, 123, 443, 8443 } }"
	awk -v rules="$RULES" -v pairs="$PAIRS" 'BEGIN {
		per = int(rules / pairs);
		for (p = 0; p < pairs; p++) {
			printf "  chain pair%d {\n", p;
			printf "    ct state established,related ct mark & 0xff == %d accept\n", p + 1;
			printf "    ct state new ct mark set ct mark & 0xffffff00 | %d\n", p + 1;
			for (r = 0; r < per; r++) {
				a = (p * 256 + r) % 65536;
				m = r % 5;
				if (m == 0) printf "    ip saddr 10.20.%d.%d tcp dport { 80, 443, %d } counter accept\n", int(a / 256), a % 256, 1024 + r;
				else if (m == 1) printf "    ip6 saddr 2001:db8:20:%x::/64 tcp dport @ports counter accept\n", a;
				else if (m == 2) printf "    iifname \"lan%d\" oifname \"wan%d\" ip daddr 10.30.%d.0/24 udp dport %d counter accept\n", p, r % 4, a % 256, 1024 + r;
				else if (m == 3) printf "    ip6 daddr 2001:db8:30:%x::1 meta l4proto tcp counter log prefix \"p%dr%d\" group 0 accept\n", a, p, r;
				else printf "    ip saddr 10.40.%d.0/24 ip daddr != 10.41.0.0/16 counter drop\n", a % 256;
			}
			printf "    accept\n  }\n";
		}
	}'
	echo "  chain forward {"
	echo "    type filter hook forward priority 0; policy drop;"
	echo "    oifname \"eth0\" counter name leak drop"
	echo "    ct state invalid drop"
	echo "    ip daddr @big4 counter name hit4 drop"
	echo "    ip6 daddr @big6 counter name hit6 drop"
	echo "    iifname vmap { \"ctg0\" : jump pair0, \"cts0\" : jump pair1 }"
	echo "  }"
	echo "  chain postrouting {"
	echo "    type nat hook postrouting priority 100; policy accept;"
	echo "    oifname \"cts0\" ip saddr 10.66.0.0/16 masquerade"
	echo "  }"
	echo "}"
} >"$F.rules"

nft -c -f "$F.rules" || { echo "FATAL: ruleset rejected"; exit 2; }

load() { # label file
	before=$(mi MemAvailable); bs=$(mi Slab); bv=$(mi VmallocUsed); bp=$(mi Percpu)
	sampler_start "$RUN/$1.sample"
	t0=$(date +%s)
	$TIME -f '%M' -o "$RUN/$1.time" nft -f "$2" || { echo "FATAL: load failed: $1"; sampler_stop; exit 2; }
	t1=$(date +%s)
	sleep 2
	sampler_stop
	sleep 1
	snap "$1"
	used=$((before - $(mi MemAvailable)))
	row "$1" "seconds=$((t1 - t0))" "nft_peak_rss_mib=$(($(cat "$RUN/$1.time") / 1024))" "avail_delta_mib=$((used / 1024))" "slab_delta_mib=$((($(mi Slab) - bs) / 1024))" "vmalloc_delta_mib=$((($(mi VmallocUsed) - bv) / 1024))" "percpu_delta_kb=$(($(mi Percpu) - bp))" "lowest_avail_during_mib=$(sampler_min_avail_mib "$RUN/$1.sample")"
}

snap nft-before
load nft-rules-only "$F.rules"
rc=$(nft list table inet flintwall | grep -c counter)
echo "rules with a counter, read back from the kernel: $rc"
[ "$rc" -ge "$RULES" ] && pass "$rc rules are in the kernel" || fail "only $rc rules read back"

{ echo "add element inet flintwall big4 {"; v4elements "$ELEMENTS"; echo "}"; } >"$F.v4"
load nft-v4-$ELEMENTS "$F.v4"
n4=$(nft list set inet flintwall big4 | tr ',' '\n' | grep -c '10\.')
[ "$n4" -eq "$ELEMENTS" ] && pass "big4 reads back $n4 elements" || fail "big4 reads back $n4, wanted $ELEMENTS"

{ echo "add element inet flintwall big6 {"; v6elements "$ELEMENTS"; echo "}"; } >"$F.v6"
load nft-v6-$ELEMENTS "$F.v6"
n6=$(nft list set inet flintwall big6 | tr ',' '\n' | grep -c '2001:db8:a')
[ "$n6" -eq "$ELEMENTS" ] && pass "big6 reads back $n6 elements" || fail "big6 reads back $n6, wanted $ELEMENTS"

# Loaded: the replacement the design uses, whole sets in one transaction, with 1% of entries moved.
# The old and new sets both exist until it commits, so this is the peak to plan for.
d=$((ELEMENTS / 100))
{
	echo "flush set inet flintwall big4"
	echo "add element inet flintwall big4 {"; v4elements "$((ELEMENTS - d))"; v4elements "$d" "$((ELEMENTS + 1000))"; echo "}"
	echo "flush set inet flintwall big6"
	echo "add element inet flintwall big6 {"; v6elements "$((ELEMENTS - d))"; v6elements "$d" "$((ELEMENTS + 1000))"; echo "}"
} >"$F.replace"
load nft-replace-both "$F.replace"

# What reading it back costs, as showing the kernel's truth does this
$TIME -f '%M' -o "$RUN/list.time" nft list ruleset >/dev/null
row nft-list-ruleset "nft_peak_rss_mib=$(($(cat "$RUN/list.time") / 1024))"

# Positive and negative controls, on both families. The first element of each set must be dropped
# by its set, and a destination outside the sets must reach conntrack.
b4=$(nft list counter inet flintwall hit4 | awk '/packets/ {print $2}')
b6=$(nft list counter inet flintwall hit6 | awk '/packets/ {print $2}')
ip netns exec fwt-ctgen ping -c 2 -i 0.2 -W 1 10.0.0.1 >/dev/null 2>&1
ip netns exec fwt-ctgen ping -6 -c 2 -i 0.2 -W 1 2001:db8:a000:0::1 >/dev/null 2>&1
a4=$(nft list counter inet flintwall hit4 | awk '/packets/ {print $2}')
a6=$(nft list counter inet flintwall hit6 | awk '/packets/ {print $2}')
[ "$a4" -ge "$((b4 + 2))" ] && pass "IPv4 set member dropped by the set" || fail "IPv4 set counter stayed at $a4"
[ "$a6" -ge "$((b6 + 2))" ] && pass "IPv6 set member dropped by the set" || fail "IPv6 set counter stayed at $a6"
ip netns exec fwt-ctgen ping -c 1 -W 1 198.51.100.200 >/dev/null 2>&1
ip netns exec fwt-ctgen ping -6 -c 1 -W 1 2001:db8:77::200 >/dev/null 2>&1
[ -n "$(conntrack -L -d 198.51.100.200 2>/dev/null)" ] && pass "IPv4 non-member reached conntrack" || fail "IPv4 non-member didn't reach conntrack"
[ -n "$(conntrack -L -f ipv6 -d 2001:db8:77::200 2>/dev/null)" ] && pass "IPv6 non-member reached conntrack" || fail "IPv6 non-member didn't reach conntrack"
leak=$(nft list counter inet flintwall leak | awk '/packets/ {print $2}')
[ "$leak" = 0 ] && pass "nothing was forwarded to the management interface" || fail "$leak packets tried to leave by the management interface"
snap nft-all-loaded
procs nft-all-loaded
exit "$FAILED"

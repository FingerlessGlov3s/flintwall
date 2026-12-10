#!/bin/sh
# Q1: the delete failure does not depend on the set size, by this test's hypothesis, but on how many
# ranges one delete statement holds. Sweep that on a small set, on both families, then read the
# netlink messages nft actually sends.
. "$(dirname "$0")/lib.sh"
topology
F=$OUT/bd2
in_fw nft -f - <<'NFT'
table inet t {
	set big { type ipv4_addr; flags interval; }
	set big6 { type ipv6_addr; flags interval; }
}
NFT
el4w() { awk -v n="$1" 'BEGIN { for (i = 0; i < n; i++) printf "240.%d.%d.0/24,\n", int(i / 128), (i % 128) * 2 }'; }
el6() { awk -v n="$1" 'BEGIN { for (i = 0; i < n; i++) printf "2001:db8:%x::/48,\n", i * 2 }'; }
load4() { { echo "flush set inet t big"; echo "add element inet t big {"; el4w 6000; echo "}"; } >"$F.l4"; $FWX nft -f "$F.l4"; }
load6() { { echo "flush set inet t big6"; echo "add element inet t big6 {"; el6 6000; echo "}"; } >"$F.l6"; $FWX nft -f "$F.l6"; }
echo "# family deletes_in_one_statement status first_error"
for d in 500 1000 1500 1600 1630 1636 1637 1638 1640 1700 2000 3000 3300 5000; do
	load4
	{ echo "delete element inet t big {"; el4w "$d"; echo "}"; } >"$F.d"
	$FWX nft -f "$F.d" 2>"$F.e"; st=$?
	echo "4 $d status=$st $(sed -n 2p "$F.e" | cut -c1-40)"
done
for d in 500 1000 1100 1200 1300 1400 1500 1600 1700 2000 3000 5000; do
	load6
	{ echo "delete element inet t big6 {"; el6 "$d"; echo "}"; } >"$F.d"
	$FWX nft -f "$F.d" 2>"$F.e"; st=$?
	echo "6 $d status=$st $(sed -n 2p "$F.e" | cut -c1-40)"
done
echo "== the same deletes, split over statements of 1,000 in one file, so one transaction"
load4
awk 'BEGIN { print "delete element inet t big {" } { print; if (NR % 1000 == 0) print "}\ndelete element inet t big {" } END { print "}" }' >"$F.d" <<EOF_LIST
$(el4w 4500)
EOF_LIST
$FWX nft -f "$F.d" 2>"$F.e"; echo "4 4500-in-statements-of-1000 status=$? $(sed -n 2p "$F.e" | cut -c1-40)"
$FWX nft list set inet t big | grep -c '/24' | sed 's/^/lines still listing a range: /'
echo "== what nft sends, for 1,700 deletes in one statement"
load4
{ echo "delete element inet t big {"; el4w 1700; echo "}"; } >"$F.d"
strace -f -e trace=sendmsg -e write=all -o "$F.st" $FWX nft -f "$F.d" 2>"$F.e"
echo "status=$?: $(sed -n 1p "$F.e" | cut -c1-100)"
"$BIN" nlparse "$F.st" | cut -c1-140 | head -20
echo "== what nft sends, for 1,700 adds in one statement"
in_fw nft flush set inet t big
{ echo "add element inet t big {"; el4w 1700; echo "}"; } >"$F.d"
strace -f -e trace=sendmsg -e write=all -o "$F.st" $FWX nft -f "$F.d" 2>"$F.e"
echo "status=$?: $(sed -n 1p "$F.e" | cut -c1-100)"
"$BIN" nlparse "$F.st" | cut -c1-140 | head -20
rm -f "$F".*

#!/bin/sh
# Q2a: does the Go netlink path produce the same set as nft? And is its difference correct?
# Checks: identical nft listing after each path, nft can delete what Go added, packets agree at range
# boundaries, the difference is right over many random generations, and the library's limits.
. "$(dirname "$0")/lib.sh"
topology
FW="ip netns exec fwa-fw"
in_fw nft -f - <<'NFT'
table inet t {
	set big { type ipv4_addr; flags interval; }
	set big6 { type ipv6_addr; flags interval; }
	chain forward { type filter hook forward priority 0; policy accept;
		ip saddr @big drop
		ip6 saddr @big6 drop
	}
}
NFT
D=$OUT/par
mkdir -p "$D"
# Awkward cases by hand, documentation ranges, the bottom and the top of the address space.
cat >"$D/h4" <<'L'
0.0.0.0-0.0.0.3
192.0.2.0/25
192.0.2.128/25
198.51.100.1
198.51.100.3
198.51.100.5-198.51.100.9
203.0.113.0/24
255.255.255.254-255.255.255.255
L
cat >"$D/h6" <<'L'
::-::3
2001:db8::/48
2001:db8:1::/48
2001:db8:2::1
2001:db8:3::-2001:db8:3::ff
ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
L
$HERE/aspd render -op replace -set big -new "$D/h4" -out "$D/h4.nft"
$HERE/aspd render -op replace -set big6 -new "$D/h6" -out "$D/h6.nft"
for fam in 4 6; do
	set=big; [ $fam = 6 ] && set=big6
	$FW nft -f "$D/h$fam.nft" && $FW nft list set inet t $set >"$D/l$fam.nft"
	$FW "$BIN" nl -op replace -set $set -new "$D/h$fam" -family $fam >/dev/null && $FW nft list set inet t $set >"$D/l$fam.go"
	if cmp -s "$D/l$fam.nft" "$D/l$fam.go"; then echo "PASS family $fam: nft list identical after nft and after Go"; else echo "FAIL family $fam: listing differs"; diff "$D/l$fam.nft" "$D/l$fam.go" | head -20; fi
	$FW "$BIN" nl -op verify -set $set -new "$D/h$fam" -family $fam
done
sed -n '/elements/,$p' "$D/l4.go" | head -12

# nft can delete and re-add a range that Go added, and Go can dump what nft added
$FW nft delete element inet t big '{ 198.51.100.5-198.51.100.9 }' && echo "PASS nft deleted a range Go added"
$FW nft add element inet t big '{ 198.51.100.5-198.51.100.9 }' && $FW "$BIN" nl -op verify -set big -new "$D/h4" -family 4

echo "== random generations, whole-range difference, checked against a dump each round"
for s in 42 43 44; do
	$FW "$BIN" fuzz -set big -family 4 -rounds 400 -seed $s -show 0 2>&1 | tail -1
	$FW "$BIN" fuzz -set big6 -family 6 -rounds 400 -seed $s -show 0 2>&1 | tail -1
	$FW "$BIN" fuzz -set big -family 4 -rounds 400 -seed $s -raw -show 0 2>&1 | tail -1
done
echo "== the same, with the smallest element-level difference: splitting a range is refused"
for s in 42 43 44; do
	$FW "$BIN" fuzz -set big -family 4 -rounds 400 -seed $s -elemdiff -show 0 2>&1 | tail -1
	$FW "$BIN" fuzz -set big6 -family 6 -rounds 400 -seed $s -elemdiff -show 0 2>&1 | tail -1
done
echo "== library limits. 100,000 separated ranges, 200,000 elements"
$HERE/aspd gen -profile sep -n 100000 -out "$D/s100k"
echo "-- default socket buffers, chunked:"
$FW "$BIN" nl -op replace -new "$D/s100k" -noforce 2>&1 | cut -c1-250
echo "-- forced buffers, chunked:"
$FW "$BIN" nl -op replace -new "$D/s100k" 2>&1 | cut -c1-250
$FW "$BIN" nl -op verify -new "$D/s100k"
echo "-- forced buffers, one message of every element, as the library's API invites:"
$FW "$BIN" nl -op replace -new "$D/s100k" -chunk 100000000 2>&1 | cut -c1-250
$FW "$BIN" nl -op verify -new "$D/s100k" 2>&1 | cut -c1-200
echo "-- forced buffers, one message of 8,000 elements (64 KiB limit):"
$FW "$BIN" nl -op replace -new "$D/s100k" -chunk 8000 2>&1 | cut -c1-250
$FW "$BIN" nl -op verify -new "$D/s100k" 2>&1 | cut -c1-200
echo "-- element order, kernel accepts?"
for o in asc rand; do
	$FW "$BIN" nl -op replace -new "$D/s100k" -order $o 2>&1 | cut -c1-200
	$FW "$BIN" nl -op verify -new "$D/s100k" 2>&1 | cut -c1-200
done
rm -rf "$D"

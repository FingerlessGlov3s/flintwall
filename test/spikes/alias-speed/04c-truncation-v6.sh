#!/bin/sh
# Q2a on IPv6: what the library does when one message holds too many elements, as 04-parity does on
# IPv4. A nested attribute's length is 16 bits, and the library neither splits nor complains.
. "$(dirname "$0")/lib.sh"
topology
D=$OUT/tr6
mkdir -p "$D"
in_fw nft -f - <<'NFT'
table inet t {
	set big { type ipv6_addr; flags interval; }
	chain forward { type filter hook forward priority 0; policy accept;
		ip6 saddr @big drop
	}
}
NFT
$HERE/aspd gen -profile sep -family 6 -n 100000 -out "$D/s"
echo "-- chunked: "
$FWX "$BIN" nl -op replace -family 6 -new "$D/s" 2>&1 | cut -c1-140
$FWX "$BIN" nl -op verify -family 6 -new "$D/s" 2>&1 | cut -c1-200
echo "-- one message of every element:"
$FWX "$BIN" nl -op replace -family 6 -new "$D/s" -chunk 100000000 2>&1 | cut -c1-140
$FWX "$BIN" nl -op verify -family 6 -new "$D/s" 2>&1 | cut -c1-200
echo "-- default socket buffers, chunked:"
$FWX "$BIN" nl -op replace -family 6 -new "$D/s" -noforce 2>&1 | cut -c1-140
rm -rf "$D"

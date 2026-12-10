#!/bin/sh
# Q2e: where the kernel's time goes when a replace sends its elements in descending order into a
# full set, against ascending. Alpine's libnftables is stripped, so 03-diff-breakdown.sh can only
# name the library for the nft case. This one needs no symbols from userspace.
# usage: 03d-perf-kernel.sh
. "$(dirname "$0")/lib.sh"
topology
F=$OUT/ps
in_fw nft -f - <<'NFT'
table inet t {
	set big { type ipv4_addr; flags interval; }
	chain forward { type filter hook forward priority 0; policy accept;
		ip saddr @big drop
	}
}
NFT
"$BIN" gen -profile sep -n 30000 -out "$F.s" >/dev/null
for o in desc asc; do
	echo "== Go replace, $o, into a full set of 30,000"
	in_fw nft flush set inet t big
	$FWX "$BIN" nl -op load -new "$F.s" >/dev/null
	perf record -q -a -F 999 -o "$F.perf" -- $FWX "$BIN" nl -op replace -new "$F.s" -order "$o" 2>&1 | cut -c1-140
	perf report -q -i "$F.perf" --sort dso,symbol 2>/dev/null | head -8 | cut -c1-90
done
rm -f "$F".*

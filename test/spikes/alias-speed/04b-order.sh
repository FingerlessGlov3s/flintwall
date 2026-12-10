#!/bin/sh
# Q2a, Q2e: the kernel's handling of element order, and when it refuses a difference.
# usage: 04b-order.sh
. "$(dirname "$0")/lib.sh"
topology
F=$OUT/ord
mkdir -p "$F"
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
GO="$FWX $BIN"
fl() { awk -F'flush_ms=' '{split($2, a, " "); print a[1]}'; }
echo "== random generations, element-level difference, details of the first failures"
$GO fuzz -set big -family 4 -rounds 400 -show 2 2>&1 | grep -v '^netlink' | head -16 | cut -c1-900
$GO fuzz -set big -family 4 -rounds 400 2>&1 | tail -1
echo "-- without the bottom or top of the address space"
$GO fuzz -set big -family 4 -rounds 400 -noedges -show 2 2>&1 | grep -v '^netlink' | head -16 | cut -c1-900
$GO fuzz -set big -family 4 -rounds 400 -noedges -show 0 2>&1 | tail -1
$GO fuzz -set big6 -family 6 -rounds 400 -noedges -show 0 2>&1 | tail -1
echo "== element order, on an empty set and on a full one (old elements inactive during the transaction)"
for n in 10000 50000 100000; do
	"$BIN" gen -profile sep -n "$n" -out "$F/s" >/dev/null
	for o in asc desc rand; do
		for r in 1 2 3; do
			in_fw nft flush set inet t big
			a=$($GO nl -op load -new "$F/s" -order "$o" 2>&1)
			case "$a" in *flush_ms*) echo "$n empty $o flush_ms=$(echo "$a" | fl)" ;; *) echo "$n empty $o REFUSED: $(echo "$a" | head -1 | cut -c1-80)" ;; esac
		done
	done
done
for n in 10000 30000; do
	"$BIN" gen -profile sep -n "$n" -out "$F/s" >/dev/null
	for o in asc desc; do
		for r in 1 2 3; do
			in_fw nft flush set inet t big
			$GO nl -op load -new "$F/s" >/dev/null
			a=$($GO nl -op replace -new "$F/s" -order "$o" 2>&1)
			echo "$n full $o flush_ms=$(echo "$a" | fl)"
		done
	done
done
echo "== ascending replace into a generation with no keys in common, below and above the old one"
awk 'BEGIN { for (i = 0; i < 100000; i++) printf "%d.%d.%d.0/24\n", 241 + int(i / 32768), int(i / 128) % 256, (i % 128) * 2 }' >"$F/low"
awk 'BEGIN { for (i = 0; i < 100000; i++) printf "%d.%d.%d.0/24\n", 245 + int(i / 32768), int(i / 128) % 256, (i % 128) * 2 }' >"$F/high"
for dir in low:high high:low; do
	for r in 1 2 3; do
		in_fw nft flush set inet t big
		$GO nl -op load -new "$F/${dir%%:*}" >/dev/null
		a=$($GO nl -op replace -new "$F/${dir##*:}" 2>&1)
		echo "100000 $dir flush_ms=$(echo "$a" | fl)"
	done
done
rm -rf "$F"

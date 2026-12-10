#!/bin/sh
# Layer 3: conntrack, with entries made by real packets through the firewall in 02-nft.sh, with the
# spec's defaults of accounting and timestamps on, and source NAT on the IPv4 ones. Leaves them there
# when given -k.
. "$(dirname "$0")/lib.sh"
. "$(dirname "$0")/topo.sh"
TABLE=conntrack
need conntrack
KEEP=0; [ "${1:-}" = -k ] && { KEEP=1; shift; }
LEVELS=${*:-100000 262144}

ct_topo
nft list table inet flintwall >/dev/null 2>&1 || { echo "FATAL: run 02-nft.sh first"; exit 2; }
modprobe nf_conntrack

# As the spec has them: /firewall/conntrack acct and timestamp default to yes
# CT_TIMESTAMP=0 is for HA runs: conntrackd aborts on entries with timestamps. See the README.
sysctl -qw net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp="${CT_TIMESTAMP:-1}"
# Long enough for entries to outlast the test, with no replies coming
sysctl -qw net.netfilter.nf_conntrack_udp_timeout=86400 net.netfilter.nf_conntrack_udp_timeout_stream=86400 net.netfilter.nf_conntrack_tcp_timeout_syn_sent=86400 net.netfilter.nf_conntrack_icmp_timeout=86400 net.netfilter.nf_conntrack_icmpv6_timeout=86400

default_max=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
default_buckets=$(cat /proc/sys/net/netfilter/nf_conntrack_buckets)
row kernel-defaults "max=$default_max" "buckets=$default_buckets"

conntrack -F 2>/dev/null
sleep 2
snap ct-empty
base_av=$(mi MemAvailable); base_sl=$(mi Slab); base_vm=$(mi VmallocUsed)

slabcount() { awk -v k="$1" '$1 == k {print $3, $4}' /proc/slabinfo; }

for level in $LEVELS; do
	# Size the table first. Levels up to the kernel's default fit as they are
	cur=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
	if [ "$level" -gt "$cur" ]; then
		sysctl -qw net.netfilter.nf_conntrack_max="$level"
		sysctl -qw net.netfilter.nf_conntrack_buckets="$level"
	fi
	sampler_start "$RUN/ct-$level.sample"
	ct_fill_to "$level"
	sampler_stop
	sleep 3
	snap "ct-$level"
	procs "ct-$level"
	have=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
	if [ "$have" -ge "$((level * 99 / 100))" ]; then
		pass "the kernel reports $have entries"
	else
		fail "the kernel reports $have entries, wanted $level"
	fi
	# Read them back, by family, with the NAT seen on them
	rm -f "$RUN/ct.list"
	/usr/bin/time -f '%M' -o "$RUN/ct.time" conntrack -L -o extended >"$RUN/ct.list" 2>/dev/null
	listed4=$(grep -c '^ipv4' "$RUN/ct.list")
	listed6=$(grep -c '^ipv6' "$RUN/ct.list")
	nat=$(grep -c 'dst=203\.0\.113\.1 ' "$RUN/ct.list")
	tcp=$(grep -c ' tcp ' "$RUN/ct.list")
	udp=$(grep -c ' udp ' "$RUN/ct.list")
	[ "$listed4" -gt 0 ] && [ "$listed6" -gt 0 ] && pass "$listed4 IPv4 and $listed6 IPv6 entries read back" || fail "listing gave $listed4 IPv4 and $listed6 IPv6"
	[ "$nat" -gt 0 ] && pass "$nat IPv4 entries have source NAT" || fail "no IPv4 entry has source NAT"
	row "ct-$level" "entries=$have" "ipv4=$listed4" "ipv6=$listed6" "nat=$nat" "tcp=$tcp" "udp=$udp" \
		"avail_delta_mib=$(((base_av - $(mi MemAvailable)) / 1024))" "slab_delta_mib=$((($(mi Slab) - base_sl) / 1024))" "vmalloc_delta_mib=$((($(mi VmallocUsed) - base_vm) / 1024))" \
		"bytes_per_entry=$(((base_av - $(mi MemAvailable)) * 1024 / (have + 1)))" "slab_nf_conntrack=$(slabcount nf_conntrack | tr ' ' '/')" \
		"buckets=$(cat /proc/sys/net/netfilter/nf_conntrack_buckets)" "list_peak_rss_mib=$(($(cat "$RUN/ct.time") / 1024))"
	rm -f "$RUN/ct.list"
done

# Does the limit hold? Past the maximum, the kernel must drop rather than grow
max=$(cat /proc/sys/net/netfilter/nf_conntrack_max)
early() { conntrack -S 2>/dev/null | sed -E 's/.*early_drop=([0-9]+).*/\1/' | awk '{s += $1} END {print s + 0}'; }
ed0=$(early)
mac=$(cat /sys/class/net/ctg0/address)
ip netns exec fwt-ctgen "$MEMTOOL" ctfill -if g0 -dst-mac "$mac" -count 50000 -rate 30000 -v6-percent 30 -src4 10.66.128.0/17 -dst4 198.51.100.128/25 -src6 2001:db8:66::/64 -dst6 2001:db8:77::/64 -seed 999 >/dev/null
sleep 2
have=$(cat /proc/sys/net/netfilter/nf_conntrack_count)
ed1=$(early)
[ "$have" -le "$max" ] && pass "at its limit the table holds $have of $max" || fail "$have entries with a limit of $max"
# These entries have no replies, so a full table drops the oldest of them for each new one, and
# doesn't log that it's full. Early drops are the sign the limit was really reached.
[ "$ed1" -gt "$ed0" ] && pass "$((ed1 - ed0)) early drops, so the table was full" || fail "no early drops, so the limit wasn't reached"
snap ct-at-limit
[ "$KEEP" = 1 ] || { conntrack -F 2>/dev/null; sleep 2; snap ct-flushed; }
exit "$FAILED"

#!/bin/sh
# Do two conntrackd really sync, with nf_conntrack_timestamp=1, on IPv4 and IPv6 entries?
#
#   sh 08-conntrackd-sync.sh [directory holding a patched libnetfilter_conntrack.so.3]
#
# conntrackd aborts on entries with event timestamps, in libnetfilter_conntrack. With no argument it
# uses the system's library, and that's the control: it has to fail. Every result is read from a
# kernel table or a conntrackd cache. In daemon mode it dies with nothing in its log, so a check
# that it's still alive is part of each result.
#
#   fwc-gen ---- fwc-a (firewall, conntrackd) ---- fwc-sink
#                  |
#                fwc-b (the other box, conntrackd)
set -u
LIB=${1:-}
TS=${TS:-1}
MEMTOOL=${MEMTOOL:-$(dirname "$0")/memtool}
D=$(mktemp -d)
FAILED=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }

A="ip netns exec fwc-a"
B="ip netns exec fwc-b"
G="ip netns exec fwc-gen"
S="ip netns exec fwc-sink"
if [ -n "$LIB" ]; then CTD="env LD_LIBRARY_PATH=$LIB conntrackd"; else CTD=conntrackd; fi

cleanup() {
	for ns in fwc-gen fwc-a fwc-b fwc-sink; do
		ip netns pids "$ns" 2>/dev/null | xargs -r kill -9 2>/dev/null
		ip netns del "$ns" 2>/dev/null
	done
	rm -rf "$D"
}
trap cleanup EXIT
trap 'exit 143' TERM INT

modprobe -a nf_conntrack nf_tables 2>/dev/null
for ns in fwc-gen fwc-a fwc-b fwc-sink; do
	ip netns add "$ns"
	ip -n "$ns" link set lo up
done
ip -n fwc-gen link add g0 type veth peer name g1 netns fwc-a
ip -n fwc-a link add s1 type veth peer name s0 netns fwc-sink
ip -n fwc-a link add hs0 type veth peer name hs1 netns fwc-b

ip -n fwc-gen addr add 10.66.0.2/16 dev g0
ip -n fwc-gen addr add 2001:db8:66::2/64 dev g0 nodad
ip -n fwc-a addr add 10.66.0.1/16 dev g1
ip -n fwc-a addr add 2001:db8:66::1/64 dev g1 nodad
ip -n fwc-a addr add 203.0.113.1/24 dev s1
ip -n fwc-a addr add 2001:db8:ee::1/64 dev s1 nodad
ip -n fwc-sink addr add 203.0.113.2/24 dev s0
ip -n fwc-sink addr add 2001:db8:ee::2/64 dev s0 nodad
ip -n fwc-a addr add 192.0.2.1/30 dev hs0
ip -n fwc-b addr add 192.0.2.2/30 dev hs1
for pair in "fwc-gen g0" "fwc-a g1" "fwc-a s1" "fwc-sink s0" "fwc-a hs0" "fwc-b hs1"; do
	set -- $pair
	ip -n "$1" link set "$2" up
done
ip -n fwc-gen route add default via 10.66.0.1
ip -n fwc-gen -6 route add default via 2001:db8:66::1
ip -n fwc-sink route add default via 203.0.113.1
ip -n fwc-sink -6 route add default via 2001:db8:ee::1
ip -n fwc-a route add 198.51.100.128/25 via 203.0.113.2
ip -n fwc-a -6 route add 2001:db8:77::/64 via 2001:db8:ee::2
$A sysctl -qw net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1 net.ipv4.conf.g1.rp_filter=0 net.ipv4.conf.all.rp_filter=0

for ns in "$A" "$B"; do
	$ns nft -f - <<EOF || { echo "FATAL: ruleset rejected"; exit 2; }
table inet t {
	chain f {
		type filter hook forward priority 0; policy accept;
		ct state new counter
	}
}
EOF
	$ns sysctl -qw net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp="$TS" \
		net.netfilter.nf_conntrack_udp_timeout=3600 net.netfilter.nf_conntrack_udp_timeout_stream=3600 \
		net.netfilter.nf_conntrack_tcp_timeout_syn_sent=3600
done
echo "timestamps: A $($A cat /proc/sys/net/netfilter/nf_conntrack_timestamp), B $($B cat /proc/sys/net/netfilter/nf_conntrack_timestamp)"

conf() { # name local peer iface
	cat >"$D/$1.conf" <<EOF
General {
	HashSize 8192
	HashLimit 65536
	LogFile $D/$1.log
	Syslog off
	LockFile $D/$1.lock
	UNIX { Path $D/$1.sock }
	NetlinkBufferSize 2097152
	NetlinkBufferSizeMaxGrowth 8388608
	Filter From Kernelspace {
		Protocol Accept { TCP UDP }
	}
}
Sync {
	Mode FTFW { }
	UDP {
		IPv4_address $2
		IPv4_Destination_Address $3
		Port 3780
		Interface $4
		SndSocketBuffer 2097152
		RcvSocketBuffer 2097152
		Checksum on
	}
}
EOF
}
conf a 192.0.2.1 192.0.2.2 hs0
conf b 192.0.2.2 192.0.2.1 hs1

fill() { # count seed
	$G "$MEMTOOL" ctfill -if g0 -dst-mac "$($A cat /sys/class/net/g1/address)" -count "$1" -rate 5000 -v6-percent 30 \
		-src4 10.66.128.0/17 -dst4 198.51.100.128/25 -src6 2001:db8:66::/64 -dst6 2001:db8:77::/64 -seed "$2" >/dev/null
}
alive() { $1 $CTD -C "$D/$2.conf" -s >/dev/null 2>&1; }

fill 2000 1
$B $CTD -C "$D/b.conf" -d 2>/dev/null
sleep 1
$A $CTD -C "$D/a.conf" -d 2>/dev/null
sleep 2
$A $CTD -C "$D/a.conf" -R 2>/dev/null
sleep 2
# What was already in the kernel goes across only by a bulk send
$A $CTD -C "$D/a.conf" -B 2>/dev/null
sleep 2
alive "$A" a && echo "conntrackd A is up" || echo "conntrackd A is already gone"

# Real connections with replies, which send update events, and more new flows. A flow of each family
# is left open, so the far side can be asked for that flow by its own ports.
$S iperf3 -s -D -p 5201
$S iperf3 -s -D -p 5202
sleep 1
$G iperf3 -c 203.0.113.2 -p 5201 --cport 41001 -b 5M -t 40 >/dev/null 2>&1 &
$G iperf3 -6 -c 2001:db8:ee::2 -p 5202 --cport 41002 -b 5M -t 40 >/dev/null 2>&1 &
fill 3000 2
i=0
while [ "$i" -lt 25 ]; do
	sleep 1
	i=$((i + 1))
	alive "$A" a || break
done
if alive "$A" a; then
	pass "conntrackd A stayed up for $i s of updates"
else
	fail "conntrackd A died after about $i s. Its log's last line: $(tail -1 "$D/a.log" | cut -c1-100)"
fi
if alive "$B" b; then pass "conntrackd B stayed up"; else fail "conntrackd B died"; fi

# Read it all before the flows end
$A conntrack -L -o extended,timestamp 2>/dev/null >"$D/a.list"
ka4=$(grep -c '^ipv4' "$D/a.list"); ka6=$(grep -c '^ipv6' "$D/a.list")
echo "kernel A: $ka4 IPv4, $ka6 IPv6"

ext=$($B $CTD -C "$D/b.conf" -e 2>/dev/null | wc -l)
echo "conntrackd B's external cache: $ext"
$B $CTD -C "$D/b.conf" -c >/dev/null 2>&1
sleep 2
$B conntrack -L -o extended,timestamp 2>/dev/null >"$D/b.list"
kb4=$(grep -c '^ipv4' "$D/b.list"); kb6=$(grep -c '^ipv6' "$D/b.list")
echo "kernel B, after commit: $kb4 IPv4, $kb6 IPv6"

[ "$kb4" -ge $((ka4 * 90 / 100)) ] && [ "$kb4" -gt 0 ] && pass "IPv4 entries reached the far kernel: $kb4 of $ka4" || fail "IPv4: $kb4 of $ka4 in the far kernel"
[ "$kb6" -ge $((ka6 * 90 / 100)) ] && [ "$kb6" -gt 0 ] && pass "IPv6 entries reached the far kernel: $kb6 of $ka6" || fail "IPv6: $kb6 of $ka6 in the far kernel"

f4=$(grep -E '^ipv4 .* tcp .*sport=41001 dport=5201' "$D/b.list" | head -1)
f6=$(grep -E '^ipv6 .* tcp .*sport=41002 dport=5202' "$D/b.list" | head -1)
[ -n "$f4" ] && pass "the open IPv4 connection is in the far kernel" || fail "the open IPv4 connection isn't in the far kernel"
[ -n "$f6" ] && pass "the open IPv6 connection is in the far kernel" || fail "the open IPv6 connection isn't in the far kernel"

# And something that wasn't sent mustn't be there
[ -z "$(grep -E 'dport=9 ' "$D/b.list" | head -1)" ] && pass "a flow nobody sent is absent" || fail "a flow nobody sent is present"

# Do the timestamps travel? Printed, for reading: each side's own record of the same connection.
echo "near: $(grep -E '^ipv4 .* tcp .*sport=41001 dport=5201' "$D/a.list" | head -1 | cut -c1-260)"
echo "far:  $(printf '%s' "$f4" | cut -c1-260)"


if [ "$FAILED" = 0 ]; then echo "RESULT: all passed"; else echo "RESULT: FAILED"; fi
exit "$FAILED"

#!/bin/sh
# On the router, a line every 2 s for <seconds>, written to /root/tp/tunmon.log, for a full table on
# a tunnel's or PPP session's WAN (scaling round 2, part C), when nothing can be asked of the router
# over SSH (a new session needs a conntrack entry too):
#   time, conntrack's entries, the WAN's IPv4 and global IPv6 address, and whether the router's own
#   ping of the far end got an answer, each family
#   tunmon.sh <wan interface> <seconds>
set -u
end=$(($(date +%s) + $2))
: >/root/tp/tunmon.log
while [ "$(date +%s)" -lt "$end" ]; do
	a4=$(ip -4 -o addr show dev "$1" 2>/dev/null | awk '{print $4}' | head -1)
	a6=$(ip -6 -o addr show dev "$1" scope global 2>/dev/null | awk '{print $4}' | head -1)
	p4=$(ping -c 1 -W 1 198.51.100.2 >/dev/null 2>&1 && echo ok || echo fail)
	p6=$(ping -6 -c 1 -W 1 2001:db8:b::2 >/dev/null 2>&1 && echo ok || echo fail)
	echo "$(date +%T) ct=$(cat /proc/sys/net/netfilter/nf_conntrack_count) v4=${a4:-none} v6=${a6:-none} ping4=$p4 ping6=$p6" >>/root/tp/tunmon.log
	sleep 1
done

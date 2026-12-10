#!/bin/sh
# A-84 and A-774: does conntrackd survive timestamped conntrack entries with this box's
# libnetfilter_conntrack? One conntrackd in a namespace, a flow of each family through it before it
# starts (its first dump) and after (its events). Run as root on a lab VM with conntrack-tools:
#
#   sh test/lab/ha-conntrackd-abort.sh 1    # nf_conntrack_timestamp on, as Flintwall has it
#   sh test/lab/ha-conntrackd-abort.sh 0    # the control: timestamps off
#
# Alpine's 1.1.1-r0 with 1 says "conntrackd EXITED, status 134" and the library's assertion in
# nfct_copy; our 1.1.1-r100 says ALIVE with both families' entries in its cache, as does 0 with
# either. Namespaces ctr-a and ctr-b and /root/ctrepro are this script's own.
ts=${1:-1}
W=/root/ctrepro; rm -rf $W; mkdir -p $W
ip netns del ctr-a 2>/dev/null; ip netns del ctr-b 2>/dev/null
ip netns add ctr-a; ip netns add ctr-b
ip link add va type veth peer name vb
ip link set va netns ctr-a; ip link set vb netns ctr-b
ip -n ctr-a addr add 192.0.2.1/24 dev va; ip -n ctr-b addr add 192.0.2.2/24 dev vb
ip -n ctr-a -6 addr add 2001:db8::1/64 dev va nodad; ip -n ctr-b -6 addr add 2001:db8::2/64 dev vb nodad
ip -n ctr-a link set va up; ip -n ctr-b link set vb up; ip -n ctr-a link set lo up
ip netns exec ctr-a nft -f - <<NFT
table inet t {
	chain in {
		type filter hook input priority 0
		ct state established,related accept
		accept
	}
}
NFT
ip netns exec ctr-a sysctl -qw net.netfilter.nf_conntrack_timestamp=$ts
echo "timestamp in ctr-a: $(ip netns exec ctr-a sysctl -n net.netfilter.nf_conntrack_timestamp)"
cat > $W/c.conf <<CONF
Sync {
	Mode FTFW { }
	UDP { IPv4_address 192.0.2.1
		IPv4_Destination_Address 192.0.2.9
		Port 3780
		Interface va
		Checksum on }
}
General {
	HashSize 8192
	HashLimit 65536
	LogFile $W/ct.log
	LockFile $W/ct.lock
	UNIX { Path $W/ct.ctl }
	NetlinkBufferSize 2097152
	NetlinkBufferSizeMaxGrowth 8388608
	Filter From Userspace { Address Ignore { IPv4_address 127.0.0.1 IPv6_address ::1 } }
}
CONF
# A flow first, so the startup dump has an entry with a timestamp.
ip netns exec ctr-b ping -c 2 -i 0.2 192.0.2.1 >/dev/null
ip netns exec ctr-b ping -c 2 -i 0.2 2001:db8::1 >/dev/null
ip netns exec ctr-a conntrackd -C $W/c.conf > $W/out.txt 2>&1 &
pid=$!
sleep 2
ip netns exec ctr-b ping -c 3 -i 0.2 192.0.2.1 >/dev/null
ip netns exec ctr-b ping -c 3 -i 0.2 2001:db8::1 >/dev/null
sleep 1
if kill -0 $pid 2>/dev/null; then echo "conntrackd ALIVE after events (pid $pid)"; ip netns exec ctr-a conntrackd -C $W/c.conf -s cache | head -4; kill $pid; wait $pid; else wait $pid; echo "conntrackd EXITED, status $?"; fi
echo "--- its output:"; cat $W/out.txt | tail -5; echo "--- its log:"; tail -5 $W/ct.log
ip netns del ctr-a; ip netns del ctr-b
apk info -v 2>/dev/null | grep libnetfilter_conntrack

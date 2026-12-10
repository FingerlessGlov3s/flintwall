#!/bin/sh
# Q5: does a large set in the path cost anything? Same path, several tables: no lookup at all, an
# empty set, and full sets. Rounds alternate the configurations, so drift shows up as spread.
#   tcp_mbps:        iperf3 with offloads as they are, so one lookup per aggregated segment
#   tcp_nogso_mbps:  iperf3 with TSO, GSO and GRO off, so one lookup per wire-sized packet
#   udp64_mbps:      iperf3 UDP with 64-byte payloads
#   rate_pps:        the probe, one sending thread, sources across the address space, none in the set.
#                    Veth forwards in the sender's softirq, so this is the cost of the whole path.
#   rtt:             ping through the firewall
# usage: 08-lookup.sh <logfile> "<configs: name:family[:list] ...>" [rounds]
. "$(dirname "$0")/lib.sh"
LOG=$1; CONFIGS=$2; ROUNDS=${3:-5}
topology
ip netns exec fwa-net iperf3 -s -D --logfile "$OUT/ip3s.log" -p 5301
sleep 0.5
offload() { # on|off
	for spec in fwa-client:c0 fwa-fw:lan0 fwa-fw:wan0 fwa-net:n0; do
		ip netns exec "${spec%%:*}" ethtool -K "${spec##*:}" tso "$1" gso "$1" gro "$1" >/dev/null 2>&1
	done
}
setup() { # name family list
	case "$1" in
	nolookup)
		in_fw nft -f - <<'NFT'
flush ruleset
table inet t {
	counter passed { }
	chain forward { type filter hook forward priority 0; policy accept;
		counter name passed
	}
}
NFT
		;;
	empty) rules "$2" ;;
	*) rules "$2"; $FWX "$BIN" nl -op load -new "$DATA/$3" -family "$2" >/dev/null || echo "load failed" ;;
	esac
}
round=0
while [ "$round" -lt "$ROUNDS" ]; do
	round=$((round + 1))
	for spec in $CONFIGS; do
		name=$(echo "$spec" | cut -d: -f1); fam=$(echo "$spec" | cut -d: -f2); list=$(echo "$spec" | cut -d: -f3)
		setup "$name" "$fam" "$list"
		dst=10.2.0.2; [ "$fam" = 6 ] && dst=fd00:2::2
		offload on
		sleep 0.3
		t=$(ip netns exec fwa-client iperf3 -c "$dst" -p 5301 -t 4 -O 1 -f m 2>/dev/null | awk '/sender/ {for (i=1;i<=NF;i++) if ($i=="Mbits/sec") print $(i-1)}')
		o2=$(ip netns exec fwa-client ping -c 400 -i 0.005 -q "$dst" 2>/dev/null | awk -F'[/ ]+' '/rtt|round-trip/ {print "rtt_avg_us=" $8*1000 " rtt_max_us=" $9*1000}')
		offload off
		sleep 0.3
		n=$(ip netns exec fwa-client iperf3 -c "$dst" -p 5301 -t 4 -O 1 -f m 2>/dev/null | awk '/sender/ {for (i=1;i<=NF;i++) if ($i=="Mbits/sec") print $(i-1)}')
		u=$(ip netns exec fwa-client iperf3 -c "$dst" -p 5301 -t 4 -u -b 0 -l 64 -f m 2>/dev/null | awk '/receiver/ {for (i=1;i<=NF;i++) if ($i=="Mbits/sec") print $(i-1)}')
		offload on
		f=$("$BIN" probe -gw-mac "$(gwmac)" -dst "$dst" -sources "$DATA/flood$fam.classes" -rate 0 -dur 4 2>&1 | awk '/^sent=/ {print $2}')
		echo "$name/$fam tcp_mbps=$t tcp_nogso_mbps=$n udp64_mbps=$u $f $o2" | tee -a "$LOG"
	done
done

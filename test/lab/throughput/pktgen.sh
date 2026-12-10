#!/bin/sh
# Small packets: the kernel's packet generator on the client sends minimum-size UDP through the
# router to the server's port 9, where the server's NIC counts them and a raw rule drops them.
# Runs as root on the client.
#   pktgen.sh 4|6 <seconds> <router's MAC on the client side> [threads] [flows]
# Prints what the client sent; the router's and the server's counters say what got through.
# One-way UDP is never "established", so flow offload never takes these flows: this measures the
# full path per packet, every packet through the rules' first match (conntrack finds the entry).
set -u
FAM=$1 SECS=$2 MAC=$3 THREADS=${4:-4} FLOWS=${5:-64}
NIC=${NIC:-eth1}
SRC4=${SRC4:-192.0.2.2} DST4=${DST4:-198.51.100.2}
SRC6=${SRC6:-2001:db8:a::2} DST6=${DST6:-2001:db8:b::2}
PG=/proc/net/pktgen

modprobe pktgen
pgset() { echo "$2" >"$1" || echo "pktgen: '$2' refused by $1" >&2; }
pgset $PG/pgctrl reset
cpus=$(nproc)
[ "$THREADS" -gt "$cpus" ] && THREADS=$cpus
t=0
while [ "$t" -lt "$THREADS" ]; do
	dev=$NIC@$t
	pgset $PG/kpktgend_$t rem_device_all
	pgset $PG/kpktgend_$t "add_device $dev"
	f=$PG/$dev
	pgset "$f" "count 0"
	pgset "$f" "clone_skb 0"
	pgset "$f" "burst 32"
	pgset "$f" "delay 0"
	pgset "$f" "queue_map_min $t"
	pgset "$f" "queue_map_max $t"
	pgset "$f" "dst_mac $MAC"
	if [ "$FAM" = 6 ]; then
		# 64 bytes is too small to hold IPv6 and UDP with pktgen's header; 78 is its minimum
		pgset "$f" "pkt_size 78"
		pgset "$f" "src6 $SRC6"
		pgset "$f" "dst6 $DST6"
	else
		pgset "$f" "pkt_size 60"
		pgset "$f" "src_min $SRC4"
		pgset "$f" "src_max $SRC4"
		pgset "$f" "dst $DST4"
	fi
	# Each thread its own block of source ports, so the flows spread over the router's queues
	pgset "$f" "udp_src_min $((10000 + t * FLOWS))"
	pgset "$f" "udp_src_max $((10000 + t * FLOWS + FLOWS - 1))"
	pgset "$f" "udp_dst_min 9"
	pgset "$f" "udp_dst_max 9"
	pgset "$f" "flag UDPSRC_RND"
	t=$((t + 1))
done
pgset $PG/pgctrl start &
sleep "$SECS"
pgset $PG/pgctrl stop
wait
sent=0
t=0
while [ "$t" -lt "$THREADS" ]; do
	n=$(awk '/pkts-sofar/ {print $2}' "$PG/$NIC@$t")
	sent=$((sent + n))
	t=$((t + 1))
done
echo "sent=$sent kpps=$((sent / SECS / 1000)) threads=$THREADS family=$FAM"

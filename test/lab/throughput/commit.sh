#!/bin/sh
# Timed changes to a running core, for the commits under load (scaling round 2). Runs on the router,
# from /root/tp, against router.sh's core. Each prints, and adds to /root/tp/commits.log, one line:
#   <what> start=<epoch s> end=<epoch s> ms=<wall time> rc=<flint's exit>
#   commit.sh add <k>        add rule cl<k> on LAN to WAN (TCP 40000+k, nothing uses it) and commit
#   commit.sh del <k>        remove it and commit
#   commit.sh other <k>      a change in no forwarding pair: the management zone's ping rule's comment
#   commit.sh repair         a reconcile pass, as the periodic one, through /system/drift repair
#   commit.sh loop <n> <gap> n rounds of add, repair, del, repair, other, each <gap> seconds apart
set -u
D=/root/tp
R=$D/fwroot
ACK=${ACK:-W-FW-01,W-ADDR-IFACE}
flint() { "$D/flint" --socket "$R/api.sock" "$@"; }

timed() {
	what=$1
	shift
	t0=$(date +%s.%N)
	"$@" >"$D/commit.last" 2>&1
	rc=$?
	t1=$(date +%s.%N)
	line=$(awk -v w="$what" -v a="$t0" -v b="$t1" -v rc="$rc" 'BEGIN { printf "%s start=%.3f end=%.3f ms=%.0f rc=%d", w, a, b, (b - a) * 1000, rc }')
	[ "$rc" = 0 ] || line="$line $(tr '\n' ' ' <"$D/commit.last" | cut -c1-200)"
	echo "$line" | tee -a "$D/commits.log"
}

add() { printf '/firewall/rule add name=cl%s from=LAN to=WAN protocol=tcp dst-port=%s\n/commit acknowledge=%s message=cl\n' "$1" "$((40000 + $1))" "$ACK" | flint; }
del() { printf '/firewall/rule remove where name=cl%s\n/commit acknowledge=%s message=cl\n' "$1" "$ACK" | flint; }
other() { printf '/firewall/rule set where name=management-ping comment=c%s\n/commit acknowledge=%s message=cl\n' "$1" "$ACK" | flint; }
repair() { flint /system/drift repair; }

case "${1:-}" in
add) timed "add-$2" add "$2" ;;
del) timed "del-$2" del "$2" ;;
other) timed "other-$2" other "$2" ;;
repair) timed repair repair ;;
loop)
	k=0
	while [ "$k" -lt "$2" ]; do
		k=$((k + 1))
		timed "add-$k" add "$k"; sleep "$3"
		timed repair repair; sleep "$3"
		timed "del-$k" del "$k"; sleep "$3"
		timed repair repair; sleep "$3"
		timed "other-$k" other "$k"; sleep "$3"
	done ;;
*) echo "usage: commit.sh add|del|other <k> | repair | loop <n> <gap>"; exit 2 ;;
esac

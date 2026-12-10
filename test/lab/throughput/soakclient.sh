#!/bin/sh
# The client's side of the soak (scaling round 2): for <seconds>, alternating one minute of new
# connections at <rate> a second on IPv4 then IPv6 (flood.c, reading the answers), one line each in
# soak-flood.log. Runs on the client, from /root/tp, under setsid with its pid in soakclient.pid;
# scale2.sh's soak starts the steady traffic beside it.
#   soakclient.sh <seconds> <rate> <router's MAC on the client's side>
set -u
D=/root/tp
end=$(( $(date +%s) + $1 ))
rate=$2
mac=$3
fam=4
while [ "$(date +%s)" -lt "$end" ]; do
	if [ "$fam" = 4 ]; then src=203.0.113.1 dst=198.51.100.2 bits=8; else src=2001:db8:c::1 dst=2001:db8:b::2 bits=16; fi
	echo "$(date +%s) IPv$fam $(FLOOD_RX=1 "$D/flood" eth1 "$mac" "$fam" syn "$src" "$dst" 5201 60 2 "$bits" $((rate / 2)) 2>&1 | tail -1)" >>"$D/soak-flood.log"
	fam=$((10 - fam))
done

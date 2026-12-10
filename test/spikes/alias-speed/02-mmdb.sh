#!/bin/sh
# Real prefix counts, and the time and memory to extract them from MMDB files in Go.
# The databases are never in the repo. Put them in $MM (default ./mm); lists go to $DATA (./data).
# usage: 02-mmdb.sh [large-as-number]
cd "$(dirname "$0")" || exit 1
MM=${MM:-mm}; DATA=${DATA:-data}; mkdir -p "$DATA"
C=$MM/GeoLite2-Country.mmdb; A=$MM/GeoLite2-ASN.mmdb; Y=$MM/GeoLite2-City.mmdb
T() { /usr/bin/time -f "    wall=%e user=%U sys=%S maxrss_kb=%M" "$@"; }
echo "== one country, three runs, nothing written"
for r in 1 2 3; do T ./aspd mm -mode country -db "$C" -cc GB 2>&1; done
for spec in GB:gb GB,FR:gbfr US:us; do
	echo "== ${spec%%:*}, list written"
	T ./aspd mm -mode country -db "$C" -cc "${spec%%:*}" -out "$DATA/${spec##*:}" 2>&1
done
echo "== every country, one pass"
T ./aspd mm -mode every -db "$C" -top 8 -out "$DATA/all" 2>&1
T ./aspd mm -mode every -db "$C" -top 8 -out "$DATA/all" 2>&1
T ./aspd mm -mode every -db "$C" -top 8 -out "$DATA/all" 2>&1
echo "== AS numbers"
T ./aspd mm -mode topasn -db "$A" -top 5 2>&1
if [ -n "${1:-}" ]; then
	for r in 1 2 3; do T ./aspd mm -mode asn -db "$A" -asn "$1" -out "$DATA/asn" 2>&1; done
fi
echo "== one country from the larger City database, three runs"
for r in 1 2 3; do T ./aspd mm -mode country -db "$Y" -cc GB 2>&1; done
wc -l "$DATA"/*

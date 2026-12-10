#!/bin/sh
# Layer 1: the base OS, ZFS, and the ARC at each candidate cap, idle and full of real reads.
# Run straight after a reboot, with the pool not imported, so the first rows show the OS alone.
. "$(dirname "$0")/lib.sh"
TABLE=arc

DEFAULT=$(cat /root/mem/arc_default)

if ! lsmod | grep -q '^zfs '; then
	snap os-no-zfs
	procs os-no-zfs
	modprobe zfs
	sleep 3
	snap zfs-module-loaded
fi
zpool list mem >/dev/null 2>&1 || zpool import -d /dev mem
sleep 3
snap pool-imported-cold

for cap in 536870912 1073741824 "$DEFAULT"; do
	name=$((cap >> 20))m
	[ "$cap" = "$DEFAULT" ] && name=default-${name}
	arc_cap "$cap"
	zpool export mem; zpool import -d /dev mem
	echo 1 >/proc/sys/vm/drop_caches
	sleep 3
	snap "arc-$name-idle"
	arc_fill
	echo 1 >/proc/sys/vm/drop_caches
	sleep 5
	snap "arc-$name-full"
	# Reading it all again must not push it past the cap
	sampler_start "$RUN/arc-$name.sample"
	for f in /mem/fill/1 /mem/fill/2; do cat "$f" >/dev/null; done
	sampler_stop
	snap "arc-$name-after-reread"
	echo 1 >/proc/sys/vm/drop_caches
	over=$(awk -v c="$cap" 'BEGIN {m = 0} $4 > m {m = $4} END {print m - int(c / 1048576)}' "$RUN/arc-$name.sample")
	row "$name" "peak_over_cap_mib=$over"
done
exit "$FAILED"

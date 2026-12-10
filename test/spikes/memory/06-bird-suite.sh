#!/bin/sh
# Layer 4: the BIRD comparison, with the ARC full at the given cap. Rows go in results/bird.tsv.
# Nothing else from the design is running, so the figures are BIRD's and the kernel's FIB alone.
#
# Each run stops and removes what it started. Slab freed by a run isn't always back at the next run's
# start, so each row's kernel figure is a difference taken inside that run.
#
# Run it detached. Each run stops by itself if BIRD dies or doesn't converge in time.
. "$(dirname "$0")/lib.sh"
HERE=$(dirname "$0")
CAP=${CAP:-512}
export CONVERGE_LIMIT=${CONVERGE_LIMIT:-600}

lsmod | grep -q '^zfs ' || modprobe zfs
zpool list mem >/dev/null 2>&1 || zpool import -d /dev mem
arc_cap $((CAP << 20))
arc_fill

run() { echo "--- $*"; sh "$HERE/bird-run.sh" "$@" 2>&1 | grep -E 'FAIL|FATAL|ROW|crashed'; }

# A home user: only a default route, on both families
for v in 2.20.0 3.4.0; do
	run "$v" 1 1 off 1 go default
done

# The same load on each version, with all the channel tables off
for v in 2.20.0 3.4.0 3.2.4; do
	run "$v" 1 0 off
	run "$v" 1 1 off
	run "$v" 2 0 off
	run "$v" 2 1 off
done

# The routing settings' defaults: import table, keep filtered, export table
for v in 2.20.0 3.4.0; do
	run "$v" 1 1 spec
	run "$v" 2 1 spec
done

# More worker threads, as a box could configure
run 3.4.0 2 1 off 4

# Repeats of the row that decides the question
for rep in 2 3; do
	for v in 2.20.0 3.4.0; do
		run "$v" 2 1 off
	done
done

# Cross-check: a second BIRD in a namespace as the feeder, with every route sharing one attribute set
for v in 2.20.0 3.4.0; do
	run "$v" 1 1 off 1 bird
done
echo SUITE-DONE
exit 0

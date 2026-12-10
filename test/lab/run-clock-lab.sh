#!/bin/sh
# T-CLOCK-4: the lab's checks of the clock work (A-4080 to A-4088): the clock guard's stored hold,
# the webhook queue, saved captures, a volume's newest snapshot and an address's boot clock, each against the
# real wall clock stepped by the test, the real boot id and boot clock, and a real pool. The tests step the
# machine's clock, so the VM must be one of its own (a shard VM, with the pool setup-shard-box.sh makes) and idle.
#
#   VM=root@<address> SSH=... SCP=... sh test/lab/run-clock-lab.sh [phase1 | phase2]
#
# With no argument it runs everything that needs no reboot. phase1 and phase2 are the two halves of the reboot
# check: run phase1, reboot the VM (and start its pool again with setup-shard-box.sh if the test needs it), then run
# phase2. Binaries go to DIR (/root/fw-clock-lab).
set -eu
: "${VM:?set VM to root@address}"
SSH=${SSH:-ssh}
SCP=${SCP:-scp}
DIR=${DIR:-/root/fw-clock-lab}
OPTS="-o BatchMode=yes"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT
export GOOS=linux GOARCH=amd64 CGO_ENABLED=0
for p in clockguard trigger backup/dataset recon/tool recon/netdev recon/clock; do
	go test -c -o "$OUT/$(echo "$p" | tr / _).test" "./internal/$p"
done
# shellcheck disable=SC2086
$SSH $OPTS "$VM" "mkdir -p $DIR"
(cd "$OUT" && tar -cf - .) | $SSH $OPTS "$VM" "tar -C $DIR -xf -"
case "${1:-all}" in
phase1 | phase2)
	n=${1#phase}
	$SSH $OPTS "$VM" "cd $DIR && chmod +x *.test && FW_LAB_STEP_CLOCK=1 FW_LAB_PHASE=$n FW_LAB_STORE=$DIR/reboot-store.json ./clockguard.test -test.run TestLabRebootKeepsTheHold -test.v -test.count=1"
	;;
*)
	# The pool the shard VMs make; the dataset test makes and destroys a dataset of its own on it.
	# The VM's own chronyd would step the clock back after a test steps it: it is stopped for the run, and started again
	# at the end whatever happened.
	$SSH $OPTS "$VM" "cd $DIR && export FW_LAB_STEP_CLOCK=1 FW_LAB_ZPOOL=zroot && chmod +x *.test &&
	trap 'rc-service chronyd start >/dev/null 2>&1' EXIT && rc-service chronyd stop >/dev/null 2>&1;
	echo '== the whole of each package, as on a box' && for t in clockguard trigger backup_dataset recon_tool recon_netdev recon_clock; do echo \"-- \$t\"; ./\$t.test -test.count=1 2>&1 | tail -3; done &&
	echo '== the lab checks' && ./clockguard.test -test.run 'TestLabRealStep|TestStoreWithTheRealBootClock' -test.v -test.count=1 &&
	./trigger.test -test.run TestLabQueue -test.v -test.count=1 &&
	./backup_dataset.test -test.run TestLabNewest -test.v -test.count=1 &&
	./recon_tool.test -test.run TestLabSweep -test.v -test.count=1 &&
	./recon_netdev.test -test.run TestBootClockIsTheKernels -test.v -test.count=1 &&
	command -v chronyd >/dev/null || apk add --no-progress chrony >/dev/null &&
	echo '== a real chronyd and a source that is a year ahead' && FW_LAB_CHRONY=1 ./recon_clock.test -test.run TestLabOnePlainSource -test.v -test.count=1"
	;;
esac

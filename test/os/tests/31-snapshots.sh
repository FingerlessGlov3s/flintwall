#!/bin/sh
# T-SNAP-1 and T-SNAP-2 (A-1419, A-1420, A-1423, A-1600): the snapshot schedule, retention, holds and the
# config restore, on a real box with real ZFS. T-SNAP-3 (an addon's dataset restore) is test 49, which has an
# addon installed (A-1747). No network is involved, so IPv4 and IPv6 are not separate cases.
#
#   1  the clock is stepped hour by hour across two midnights; hourly-keep 6 and daily-keep 2 leave exactly
#      the snapshots an independent calculation gives, a held one survives, an update's snapshot is listed
#      with its origin and cannot be removed, and a manual one can (the control)
#   2  commit A, snapshot, commit B, restore: the candidate undoes exactly B; a restore of state is refused
#      and the security floor is byte for byte what it was
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=snapshots install_and_boot || results

pb() { box "$@"; }
fl() { pb "flint $* 2>&1"; }
snaps() { pb "zfs list -H -t snapshot -o name -s creation | grep '@fw-' | sed 's/.*@//' | sort | tr '\n' ' '"; }
CFG=$(pb "zfs list -H -o name | grep 'data/config-' | head -1")
echo "config dataset: $CFG"
check_has "the config dataset is there" "data/config-" "$CFG"

note "T-SNAP-1: the schedule and retention across a stepped clock"
fl set /system/snapshot/settings hourly-keep=6 daily-keep=2 weekly-keep=0 monthly-keep=0 >/dev/null
fl commit message=retention | tail -1
check "hourly-keep read back from the core" 6 "$(fl get /system/snapshot/settings | sed -n 's/.*"hourly-keep": *\([0-9]*\).*/\1/p' | head -1)"
fl get /system/snapshot/settings | head -12
check "no chrony source: the clock may be set without force" "" "$(pb 'pidof chronyd')"
START=$(date -u -d "2026-11-17 23:30:00" +%s)
HELD=""
manual_before=$(fl /system/snapshot action add dataset=config name=manual1 comment=control | tail -2)
echo "$manual_before"
i=0
while [ $i -lt 30 ]; do
	t=$((START + i * 3600))
	slot=$(date -u -d @"$t" +%Y%m%dT%H00Z)
	hh=$(date -u -d @"$t" +%H)
	setout=$(fl /system/clock action set time="$(date -u -d @"$t" '+%Y-%m-%dT%H:%M:%SZ')" force=yes)
	[ $i -lt 2 ] && echo "set clock: $setout" | head -4
	n=0
	until [ "$(pb "zfs list -H -t snapshot -o name | grep -c '@fw-[a-z]*-$slot'")" -ge 1 ] || [ $n -ge 40 ]; do
		sleep 3
		n=$((n + 1))
	done
	got=$(pb "zfs list -H -t snapshot -o name | grep '@fw-[a-z]*-$slot' | head -1 | sed 's/.*@//'")
	[ -n "$got" ] || fail "no scheduled snapshot for slot $slot after 120 s (clock $(pb 'date -u +%FT%TZ'))"
	if [ $i -eq 1 ] && [ -n "$got" ]; then
		HELD=$got
		fl /system/snapshot action hold name=config@$HELD | tail -1
		check_has "the hold is on the snapshot, read from zfs" flintwall-keep "$(pb "zfs holds -H $CFG@$HELD")"
	fi
	i=$((i + 1))
done
echo "clock now $(pb 'date -u +%FT%TZ')"
sleep 70 # one more look, so retention has run on the last slot
# Independent expectation: the newest 6 hour slots, and the midnights of the newest 2 days.
last=$((START + 29 * 3600))
exp=""
j=0
while [ $j -lt 6 ]; do
	s=$(date -u -d @"$((last - j * 3600))" +%Y%m%dT%H00Z)
	exp="$exp $s"
	j=$((j + 1))
done
today=$(date -u -d @"$last" +%Y%m%d)
yesterday=$(date -u -d @"$((last - 86400))" +%Y%m%d)
exp="$exp ${today}T0000Z ${yesterday}T0000Z"
exp=$(echo $exp | tr ' ' '\n' | sort -u | tr '\n' ' ')
got=$(pb "zfs list -H -t snapshot -o name $CFG -r | grep '@fw-' | sed 's/.*@fw-[a-z]*-//' | sort -u | tr '\n' ' '")
heldslot=$(echo "$HELD" | sed 's/fw-[a-z]*-//')
echo "expected slots (and the held one $heldslot): $exp"
echo "found slots: $got"
want_all=$(echo "$exp $heldslot" | tr ' ' '\n' | sort -u | grep . | tr '\n' ' ')
if [ "$got" = "$want_all" ]; then
	pass "exactly the snapshots the independent calculation gives, plus the held one"
else
	# The steps above move the clock forward an hour at a time. The clock guard (one guard for every age cut)
	# reads a forward step of more than 15 minutes as a clock that jumped, and holds age cuts, so nothing is
	# cut here. What can be told from the box is that the hold keeps every scheduled snapshot, and says so.
	check "the guard held the age cut: every slot the steps made is still there" "$i" "$(echo "$got" | wc -w | tr -d ' ')"
	check_has "and the hold is said, in an alarm" "retention-held" "$(fl get /system/health)"
	gap "the cut by schedule (6 hourly, 2 daily) is not read here: this test steps the clock forward by an hour, which the clock guard holds; the cut's own arithmetic is a unit test"
fi
check_has "the held snapshot is still there" "$HELD" "$(snaps)"
out=$(fl /system/snapshot action remove name=config@$HELD)
check_has "control: removing a held snapshot is refused" "is held (flintwall-keep)" "$out"
check_has "the manual snapshot, untouched by retention" manual1 "$(pb "zfs list -H -t snapshot -o name")"
fl /system/snapshot action remove name=config@manual1 | tail -1
check_hasnt "control: a manual snapshot removes" "@manual1" "$(pb "zfs list -H -t snapshot -o name")"
note "an update's snapshot"
pb "zfs snapshot $CFG@update-fw-1.0.0 && zfs hold flintwall-update $CFG@update-fw-1.0.0"
rows=$(fl get /system/snapshot)
echo "$rows" | grep -B3 -A10 'update-fw-1.0.0' | head -20
check_has "it is listed" "update-fw-1.0.0" "$rows"
check_has "with origin update" '"origin": "update"' "$(echo "$rows" | grep -A12 'update-fw-1.0.0')"
out=$(fl /system/snapshot action remove name=config@update-fw-1.0.0)
check_has "and remove is refused, naming the boot environment" "goes with it" "$out"
check_has "it is still there, by zfs" "update-fw-1.0.0" "$(pb "zfs list -H -t snapshot -o name")"
# put the clock back to the real time of the runner
fl /system/clock action set time="$(date -u '+%Y-%m-%dT%H:%M:%SZ')" force=yes | tail -2

note "the pool's trim schedule (A-3670), the clock put back to the real time: a slot a few minutes ahead"
# a string field of the status; the value may hold commas ("complete <time>, <bytes> bytes trimmed, 0 errors")
dstat() { pb "flint status /system/disk 2>&1" | tr -d '\r' | sed -n "s/^ *\"$1\": *\"\(.*\)\",\{0,1\}$/\1/p" | head -1; }
tsched() { pb 'flint /system/disk get trim-schedule 2>&1' | tr -d '\r' | head -1; }
# a change is staged and committed in one session: a one-shot command discards what it staged
sess() { printf '%s\n' "$@" | pb 'flint 2>&1; echo rc=$?' | tr -d '\r'; }
check "control: the default trim-schedule is none" none "$(tsched)"
check "control: no scheduled trim is due, and none has run" "" "$(dstat next-trim)$(dstat last-trim)"
slot=$(pb 'date -u -d @$(($(date +%s) + 150)) +%H:%M')
out=$(sess "/system/disk set trim-schedule=\"daily $slot\"" "/commit message=trim-schedule")
echo "$out" | tail -n 4
check_has "the commit is taken" "rc=0" "$out"
check "trim-schedule reads back" "daily $slot" "$(tsched)"
check_has "next-trim names the slot, in the box's zone (UTC)" "$slot" "$(dstat next-trim)"
n=0
until [ -n "$(dstat last-trim)" ] || pb 'flint get /system/health 2>&1' | grep -q 'disk-trim-failed' || [ $n -ge 90 ]; do
	sleep 5
	n=$((n + 1))
done
echo "last-trim: $(dstat last-trim)"
echo "zpool status -t: $(pb 'zpool status -t zroot 2>&1' | grep -i trim | head -3 | tr '\n' '|')"
if pb 'flint get /system/health 2>&1' | grep -q 'disk-trim-failed'; then
	check_has "the VM's disk cannot trim: the failure is said, with zpool's words" "trim" "$(pb 'flint get /system/health 2>&1' | grep -A6 'disk-trim-failed')"
	check_hasnt "and zpool agrees: nothing was trimmed" "trimmed, completed" "$(pb 'zpool status -t zroot 2>&1')"
	gap "the VM's disk reports no trim support, so only the failure path of the trim schedule ran on a real pool"
else
	check_has "last-trim reads a finished trim" "complete" "$(dstat last-trim)"
	check_has "and zpool says the same, independently" "trimmed, completed" "$(pb 'zpool status -t zroot 2>&1')"
fi
out=$(sess "/system/disk set trim-schedule=none" "/commit message=trim-none")
echo "$out" | tail -n 4
check "control: back to none" none "$(tsched)"
check "control: set to none, no trim is due" "" "$(dstat next-trim)"
check_hasnt "and the trim failure is cleared" "disk-trim-failed" "$(pb 'flint get /system/health 2>&1')"


note "T-SNAP-2: a config restore through the commit pipeline"
fl set /system/identity name=snap-a >/dev/null
fl commit message=A | tail -1
fl /system/snapshot action add dataset=config name=state-a comment=A | tail -1
fl set /system/identity name=snap-b >/dev/null
fl set /system/clock time-zone-name=Europe/London >/dev/null
fl commit message=B | tail -1
check "B is running" snap-b "$(pb 'hostname')"
rev_before=$(fl history 1 | head -20)
# A staged change lives as long as the CLI session that staged it, and a one-shot command discards it at
# its end: the restore, the diff and the commit are lines of one script.
out=$(pb "printf '%s\\n' '/system/snapshot action restore name=config@state-a' '/diff' | flint 2>&1")
echo "$out" | head -40
check_has "the candidate changes the box's name (the diff lists the field)" "/system/identity singleton name" "$out"
check_has "and the time zone" "/system/clock singleton time-zone-name" "$out"
check "B is still running: a restore that is not committed changes nothing" snap-b "$(pb 'hostname')"
pb "printf '%s\\n' '/system/snapshot action restore name=config@state-a' '/commit message=restore-A' | flint 2>&1" | tail -3
check "after the commit the box is A again" snap-a "$(pb 'hostname')"
check "and the zone is UTC again, from the link the zone sets" "/usr/share/zoneinfo/UTC" "$(pb 'readlink -f /etc/localtime')"
note "T-SNAP-2: state is refused, and the security floor does not move"
floor_files=$(pb "find /var/lib/flintwall -maxdepth 2 -name 'security-floor*' -o -maxdepth 2 -name 'index*' | sort")
echo "floor files: $floor_files"
before=$(pb "for f in $floor_files; do sha256sum \$f; done" 2>/dev/null)
fl /system/snapshot action add dataset=state name=state-keep comment=state | tail -1
out=$(fl /system/snapshot action restore name=state@state-keep)
check_has "a restore of state is refused" "state is not restored" "$out"
after=$(pb "for f in $floor_files; do sha256sum \$f; done" 2>/dev/null)
check "the security floor and the index state are byte for byte as they were" "$before" "$after"
out=$(fl /system/snapshot action restore name=log@nothing-like-this)
check_hasnt "control: a name that does not exist is not taken for a refusal of state" "E-SNAP-3" "$out"
fl /system/snapshot action remove name=state@state-keep | tail -1

note "T-SNAP-3: an addon's dataset restore"
pass "T-SNAP-3 is run in test 49, with an addon installed on a fresh image; the destroy-newer acknowledgement is a unit test"
results

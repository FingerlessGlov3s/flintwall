#!/bin/sh
# The clock guard's store on a real box (A-3654, A-3671): where each place was first refused is kept in
# /var/lib/flintwall/clockguard.json (the clock directory; a config restore does not touch it), and a real restart of the core reads it back. No network is involved, so
# IPv4 and IPv6 are not separate cases.
#
# A refusal that is recorded is the one-pass cap's (a pass that would remove more than half of a place at
# once), not a forward step's (which is held and not recorded). To make one without a step the core sees:
# the history is kept by age (history-retention=1d), fifteen commits are made with the clock set 20 days back,
# the core is stopped, the clock put right, and the core started: its first look at the clock takes a
# reading and sees no step, and the history pass then finds every old commit but the newest expired.
#   control  before that, the store holds no refusal
#   1        the store is on the box with the history in it, and the retention-held alarm names it
#   2        a restart of the core: the store is the same (the same first refusal), the alarm is still there,
#            the core is a new process
#   3        a store that cannot be read: said in the log and in the alarm (control for 2's quiet log); put
#            back, and the next restart reads it again
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=clockguard install_and_boot || results

pb() { box "$@"; }
fl() { pb "flint $* 2>&1"; }
sess() { printf '%s\n' "$@" | pb 'flint 2>&1; echo rc=$?' | tr -d '\r'; }
health() { fl get /system/health; }
core_up() { _n=0; until health | grep -q '"id"' || [ $_n -ge 60 ]; do sleep 2; _n=$((_n + 1)); done; }
CG=/var/lib/flintwall/clockguard.json # the state dataset, beside the core's other state, not the config root the core runs with (CGS-1, A-3790)
cg_read() { pb "grep -c first-refused $CG 2>/dev/null; grep -a 'first-refused' $CG 2>/dev/null | sed 's/\.[0-9]*Z/Z/' | sort"; }

note "control: a fresh box's store holds no refusal"
check_hasnt "no first refusal is recorded" "first-refused" "$(pb "cat $CG 2>&1")"
check_hasnt "and no retention alarm is raised" "retention-held" "$(health)"

note "the history by age, fifteen commits 20 days in the past"
REAL=$(date -u +%s)
PAST=$((REAL - 20 * 86400))
fl /system/clock action set time="$(date -u -d @"$PAST" '+%Y-%m-%dT%H:%M:%SZ')" force=yes | tail -n 2
sleep 5
out=$(sess '/system/settings set history-retention=1d' '/commit message=age')
echo "$out" | tail -n 3
check_has "history-retention=1d is taken" "rc=0" "$out"
i=0
while [ $i -lt 15 ]; do
	printf '/system/identity set name=cg-%s\n/commit message="cg %s"\n' "$i" "$i"
	i=$((i + 1))
done | pb 'flint 2>&1' >/dev/null 2>&1 || true
sleep 1
echo "clock on the box: $(pb 'date -u +%FT%TZ'), history rows: $(pb 'flint history 2>&1' | grep -c '"rev"')"
check_hasnt "control: nothing is refused while the clock and the commits agree" "first-refused" "$(pb "cat $CG 2>&1")"

note "the clock put right while the core is stopped, then the core started"
pb 'rc-service flintwalld stop' >/dev/null 2>&1
pb "date -u -s @$(date -u +%s)" >/dev/null 2>&1
pid_before=$(pb 'pidof flintwalld')
pb 'rc-service flintwalld start' >/dev/null 2>&1
core_up
echo "clock on the box now: $(pb 'date -u +%FT%TZ')"
# one more commit makes the history pass run (it is cut at a commit as well as after a start)
out=$(sess '/system/identity set name=cg-last' '/commit message=cg-last')
echo "$out" | tail -n 2
n=0
until pb "grep -q first-refused $CG 2>/dev/null" || [ $n -ge 30 ]; do sleep 4; n=$((n + 1)); done
echo "history rows now: $(pb 'flint history 2>&1' | grep -c '"rev"')"

note "1: the store and the alarm"
check_has "the store is on the box, with a first refusal in it" "first-refused" "$(pb "cat $CG 2>&1")"
check_has "and names the history" "the history" "$(pb "cat $CG 2>&1")"
check_has "the retention-held alarm is raised" "retention-held" "$(health)"
check_has "and the alarm names the history" "the history: an age cut would remove" "$(health)"
check "the history was not cut: the old commits are still there" "yes" "$([ "$(pb 'flint history 2>&1' | grep -c '"rev"')" -ge 15 ] && echo yes || echo no)"
cg_before=$(cg_read)
echo "store: $cg_before"
pid_before=$(pb 'pidof flintwalld')

note "2: a real restart of the core reads the store back"
pb 'rc-service flintwalld restart' >/dev/null 2>&1
core_up
check_hasnt "control: the core is a new process" "$pid_before" "$(pb 'pidof flintwalld')"
check_has "the store is still there after the restart" "first-refused" "$(pb "cat $CG 2>&1")"
# the alarm is raised by a pass of the history cut, which a commit makes: the pass finds the place's refusal begun
# before the restart, so the store is not written again with a later time
out=$(sess '/system/identity set name=cg-after' '/commit message=cg-after')
n=0
until health | grep -q retention-held || [ $n -ge 90 ]; do sleep 2; n=$((n + 1)); done
check_has "and the alarm is raised again by the next pass" "retention-held" "$(health)"
check "the first refusal is the one from before the restart (to the second)" "$cg_before" "$(cg_read)"
check_hasnt "the log says nothing of an unreadable store" "could not be read" "$(pb 'tail -n 200 /var/log/flintwalld.log 2>&1')"

note "3: a store that cannot be read"
echo "store before the damage: $(pb "cat $CG 2>&1" | tr -d '[:space:]')"
pb "cp $CG /run/clockguard.good; printf 'not json' > $CG; rc-service flintwalld restart" >/dev/null 2>&1
core_up
sess '/system/identity set name=cg-bad' '/commit message=cg-bad' >/dev/null
n=0
until health | grep -q retention-held || [ $n -ge 90 ]; do sleep 2; n=$((n + 1)); done
check_has "the log says so" "could not be read" "$(pb 'tail -n 200 /var/log/flintwalld.log 2>&1')"
check_has "and so does the alarm" "could not be read" "$(health)"
pb "cp /run/clockguard.good $CG; rc-service flintwalld restart" >/dev/null 2>&1
core_up
echo "store after the put-back and restart: $(pb "cat $CG 2>&1" | tr -d '[:space:]')"
check "put back, the next restart reads the same first refusal" "$cg_before" "$(cg_read)"
note "4: a store an older core left in the config root is moved to the state directory (CGS-1)"
OLDCG=/config/clockguard.json
pb 'rc-service flintwalld stop' >/dev/null 2>&1
pb "cp $CG $OLDCG.new && mv $OLDCG.new $OLDCG && rm -f $CG"
check "control: the store is in the config root and not at the new path" "1 0" "$(pb "[ -s $OLDCG ] && echo -n 1; echo -n ' '; [ -e $CG ] && echo -n 1 || echo -n 0")"
pb 'rc-service flintwalld start' >/dev/null 2>&1
core_up
sess '/system/identity set name=cg-moved' '/commit message=cg-moved' >/dev/null
check "the store is at the new path with the same first refusal" "$cg_before" "$(cg_read)"
check "and none is left in the config root" "gone" "$(pb "[ -e $OLDCG ] && echo present || echo gone")"

results

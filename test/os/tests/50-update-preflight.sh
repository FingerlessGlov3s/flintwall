#!/bin/sh
# T-UPD-22 and T-UPD-23: the new image's `flintwalld preflight` (A-2069) and the updater's control group at the
# core's start (A-2068), on a box installed from $FROM, with $GOOD's release as the new image.
#
# a. A config with the resolver and the NTP client in use, on IPv4 and IPv6 servers, passes `install
#    check=yes`, with a `daemon <name>` row for each daemon's own check: unbound and chronyd accept the
#    migrated config, the daemons the config does not run are "not in use". Read as root and through
#    the first user's CLI over IPv6.
# b. The same config with one line the resolver refuses, put in the running revision's record by hand
#    as a migration that went wrong would leave it (nothing before unbound's own check reads it), is
#    refused: the `daemon unbound` row fails with unbound's own words, the others still pass. Put back,
#    it passes again (the control after the deny).
# c. Nothing of the checks is left: no mount below the run directory, no scratch.
# d. An updater run cut short by the core stopping leaves its control group with a process in a
#    session of its own; the core's next start ends it and removes the group. The positive control is
#    the process alive before the restart.
#
# Needs the releases test 15 and 19 use (run-all.sh's updates stage).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run: calibrate it from the next full run.
need_checks 16
FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
BOX6=${BOX6:-2001:db8:90::11}
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM: run prepare with VERSION=$FROM"; results; }
REL=$WORK/releases
[ -s "$REL/lab.pub" ] && [ -s "$REL/flintwall-$GOOD-x86_64.fwi" ] || { fail "no $REL/lab.pub and flintwall-$GOOD-x86_64.fwi: run the updates stage"; results; }

note "a fresh install of $FROM, with an IPv6 management address"
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" || results

STAGE=/var/lib/flintwall/staging
FILE=flintwall-$GOOD-x86_64.fwi
cli() { box "flint $* 2>&1; echo rc=\$?"; }
session() { box 'flint 2>&1; echo rc=$?'; }
state() { box 'flint status /system/update 2>&1' | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
status() { box 'flint status /system/update 2>&1'; }
status6() { ADMIN_ADDR=$BOX6 admin '/system/update status' 2>&1; }
# row <name>: the last preflight's line for one row, from status.
row() { status | grep -o "\"$1: [^\"]*\"" | head -1; }
wait_state() { # <state prefix> <seconds>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		case $(state) in "$1"*) return 0 ;; esac
		sleep 3
	done
	return 1
}
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
box "cat >$STAGE/$FILE" <"$REL/$FILE"

note "a. a config the daemons accept"
out=$(printf '%s\n' \
	'/ip/dns set servers=192.0.2.53,2001:db8::53 custom-server="val-log-level: 1"' \
	'/system/ntp/client/server add address=192.0.2.123' \
	'/system/ntp/client/server add address=2001:db8::123' \
	'/commit message="test 50: resolver and NTP" acknowledge=W-DNS-18' | session)
check_has "the config is committed" "rc=0" "$out"
check_hasnt "and not refused" "rejected" "$out"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_has "check=yes is accepted" "rc=0" "$out"
wait_state idle 400 && pass "the check ends idle" || fail "the check did not end: $(state)"
st=$(status)
check_has "the check passed" "passed" "$st"
check_hasnt "no row says the daemon checks did not run" "daemon checks:" "$st"
check_has "unbound's own check accepts the migrated config" "daemon unbound: pass accepts the migrated config" "$st"
check_has "chronyd's too, with an IPv4 and an IPv6 source" "daemon chronyd: pass accepts the migrated config" "$st"
check_has "sshd's" "daemon sshd: pass accepts the migrated config" "$st"
check_has "nft's" "daemon nft: pass accepts the migrated config" "$st"
check_has "a daemon this config does not run is not in use" "daemon bird: pass not in use" "$st"
for d in kea keepalived radvd; do
	check_has "a row for $d" "daemon $d: pass" "$st"
done
check_has "the rows over IPv6 through the first user's CLI" "daemon unbound: pass" "$(status6)"
check "nothing was prepared" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"

note "c. nothing of the checks is left"
check "no mount left below the update's run directory" "" "$(box "grep -E ' [^ ]*/migrate(/| )' /proc/mounts")"

note "b. a migrated config unbound refuses"
rec=$(box 'ls /config/config/commits/*.commit.json | tail -1' | tr -d '\r')
check_has "the running revision's record holds the line" "val-log-level: 1" "$(box "cat $rec")"
box "cp -p $rec /tmp/record.kept && sed -i 's/val-log-level: 1/val-log-levelx: 1/' $rec"
check_has "the record now holds a line unbound refuses" "val-log-levelx: 1" "$(box "cat $rec")"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_has "check=yes is accepted to run" "rc=0" "$out"
wait_state failed 400 && pass "the check is refused" || fail "the check was not refused: $(state)"
st=$(status)
check_has "the refusal is in status" "refused" "$st"
r=$(row "daemon unbound")
check_has "the unbound row fails" "daemon unbound: fail" "$r"
check_has "with unbound's own words on the line it refused" "val-log-levelx" "$r"
check_has "and the refusal's code" "E-UPDATE-PREFLIGHT" "$r"
check_has "another daemon's row still passes" "daemon sshd: pass" "$st"
check_has "the failed row over IPv6 too" "daemon unbound: fail" "$(status6)"
check "nothing was prepared" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
box "cp -p /tmp/record.kept $rec && rm -f /tmp/record.kept"
check_has "the record is put back" "val-log-level: 1" "$(box "cat $rec")"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
wait_state idle 400 && pass "control: the check after the record is put back ends idle" || fail "control: $(state)"
check_has "control: and passes, unbound accepting the config" "daemon unbound: pass accepts" "$(status)"
check "no mount left after a refused check either" "" "$(box "grep -E ' [^ ]*/migrate(/| )' /proc/mounts")"

note "d. an updater run cut short by the core: its group is swept at the next start"
G=/sys/fs/cgroup/flintwall-updater
box "mkdir -p $G/run-1-1 && sh -c 'echo \$\$ >$G/run-1-1/cgroup.procs; exec su -s /bin/sh flintwall-update -c \"exec setsid sleep 600\"' </dev/null >/dev/null 2>&1 &" || true
sleep 2
pid=$(box "cat $G/run-1-1/cgroup.procs 2>/dev/null | head -1" | tr -d '\r')
check_has "positive control: a process of the updater's uid is in the left group" "994" "$(box "[ -n '$pid' ] && stat -c %u /proc/$pid")"
check "positive control: in a session of its own" "$pid" "$(box "cut -d' ' -f6 /proc/$pid/stat")"
box 'rc-service flintwalld restart' >/dev/null 2>&1
wait_admin 120 >/dev/null 2>&1 || true
t=$(date +%s)
until [ -z "$(box "[ -d /proc/$pid ] && echo alive")" ] || [ $(($(date +%s) - t)) -gt 60 ]; do sleep 2; done
check "the process left in the group is ended by the core's start" "" "$(box "[ -d /proc/$pid ] && echo alive")"
check "and the group is removed" "" "$(box "[ -d $G/run-1-1 ] && echo there")"
check_hasnt "no update-run-group alarm after a sweep that worked" "update-run-group" "$(box 'flint /system/health print 2>&1')"
results

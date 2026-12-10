#!/bin/sh
# The update flow's owed box checks, on one fresh install of $FROM with $GOOD's release:
#   A prepared.json that names the running version (a power cut between the record's close and the
#             file's removal): it blocks an install (control), a cancel removes it and keeps the running
#             version, and the boot's report removes it
#   Kept offers whose index cannot be read are not installed from: a check keeps the index, the index
#             file is damaged, and `install version=` is refused with the reason, over IPv4 and IPv6 mirrors
#             (the control is the same install before the damage)
#   A-3152    `verify deep=yes` is an update operator's: a reader's SSH session is refused, the same user with
#             deep=no and an updater with deep=yes are not (both families for the refusal)
#   Fw-update killed with -9 after TRIAL.EFI is written and before the trial's boot entry exists (a
#             shim makes efibootmgr's create wait and fail): the box restarted in that state runs the old
#             version, the state says what happened, a cancel puts TRIAL.EFI back, and an install arms again
# The checks read the kernel, the ESP and the firmware, not only the core's words.
#
# Needs the releases test 19 does (run-all.sh's updates stage).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
need_checks 30

fresh_install || results
put "$FILE"
settings "/system/update set reboot-delay=300s confirm=auto" >/dev/null
KA=sda

note "a prepared.json that names the running version"
box "printf '%s\n' '{\"be\":\"fw-$FROM\",\"from\":\"$FROM\",\"version\":\"$FROM\",\"manifest\":{},\"counter\":0,\"preflight\":null,\"By\":\"test\",\"How\":\"install\"}' >/var/lib/flintwall/update/prepared.json"
check "the file is there" "1" "$(box 'ls /var/lib/flintwall/update/prepared.json | wc -l')"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
wait_state idle 120 >/dev/null 2>&1 || wait_state failed 5 >/dev/null 2>&1
st=$(status)
echo "$st" | grep -a "busy\|prepared" | sed 's/^/      /'
check_has "control: preflight's busy row names the stale preparation" "is prepared" "$st"
left=$(box 'ls /var/lib/flintwall/update/prepared.json 2>/dev/null | wc -l')
note "after the install check the stale file is $([ "$left" = 1 ] && echo still there || echo gone: the check took it away)"
out=$(cli /system/update cancel)
echo "      the core's cancel: $(echo "$out" | tr '\n' ' ')"
if [ "$left" = 1 ]; then
	out=$(fwu cancel 2>&1; echo rc=$?)
	check_has "fw-update's own cancel is accepted" "rc=0" "$out"
fi
check "no prepared.json is left" "0" "$(box 'ls /var/lib/flintwall/update/prepared.json 2>/dev/null | wc -l')"
check "the running version is untouched" "$A" "$(root_now)"
check "its boot environment is still there" "1" "$(box "zfs list -H -o name $A | wc -l")"
box "printf '%s\n' '{\"be\":\"fw-$FROM\",\"from\":\"$FROM\",\"version\":\"$FROM\",\"manifest\":{},\"counter\":0,\"preflight\":null,\"By\":\"test\",\"How\":\"install\"}' >/var/lib/flintwall/update/prepared.json"
expect_new_boot
box reboot >/dev/null 2>&1
wait_down 300 && wait_up 400
sleep 20
check "the boot's report removed it" "0" "$(box 'ls /var/lib/flintwall/update/prepared.json 2>/dev/null | wc -l')"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_has "an install check is accepted after it" "rc=0" "$out"
wait_state idle 300 && pass "and ends" || fail "not idle: $(state)"

note "a check beside a real preparation changes nothing"
cli /system/update install file=$FILE prepare=yes ack=no-watchdog >/dev/null
wait_state prepared 400 && pass "a real preparation of $GOOD" || fail "not prepared: $(state)"
check "control: its record is there" "1" "$(box 'ls /var/lib/flintwall/update/prepared.json 2>/dev/null | wc -l')"
check "control: and its boot environment" "1" "$(box "zfs list -H -o name $B 2>/dev/null | wc -l")"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
echo "      a check beside it: $(echo "$out" | tr '\n' ' ' | cut -c1-200)"
sleep 20
echo "      state: $(state)"
check "the check left the record" "1" "$(box 'ls /var/lib/flintwall/update/prepared.json 2>/dev/null | wc -l')"
check "and the preparation's boot environment" "1" "$(box "zfs list -H -o name $B 2>/dev/null | wc -l")"
out=$(cli /system/update cancel)
check_has "a cancel takes the preparation away" "rc=0" "$out"
check "its boot environment is gone" "0" "$(box "zfs list -H -o name $B 2>/dev/null | wc -l")"
check "and its record" "0" "$(box 'ls /var/lib/flintwall/update/prepared.json 2>/dev/null | wc -l')"
wait_state idle 120 >/dev/null 2>&1

note "kept offers with no readable index"
[ -s "$REL/index/index.json" ] || { fail "no $REL/index: the updates stage makes it"; results; }
cp "$REL/$FILE" "$REL/index/$FILE"
P4=8741
P6=8742
pid4=$(serve_dir "$REL/index" "$P4" 4)
pid6=$(serve_dir "$REL/index" "$P6" 6)
trap 'stop_serving "$pid4"; stop_serving "$pid6"' EXIT
sleep 1
use_source() {
	printf '/system/update set source=%s channel=testing download-rate=10M\n/commit message="mirror" acknowledge=W-UPDATE-HTTP\n' "$1" | session | grep -q 'rc=0'
}
for fam in 4 6; do
	if [ "$fam" = 4 ]; then URL=http://$HOST4:$P4; else URL="http://[$HOST6]:$P6"; fi
	use_source "$URL" && pass "IPv$fam: source set" || fail "IPv$fam: source not set"
	cli /system/update check >/dev/null
	sleep 6
	check_has "IPv$fam: control: the check kept an index and offers $GOOD" "$GOOD" "$(status)"
	out=$(cli /system/update install version=$GOOD check=yes ack=no-watchdog)
	check_has "IPv$fam: control: install version= is accepted with the index readable" "rc=0" "$out"
	wait_state idle 400 && pass "IPv$fam: and ends" || fail "IPv$fam: not idle: $(state)"
	box "cp /var/lib/flintwall/update/index-state.json /var/tmp/index-state.good"
	box "printf 'not json at all' >/var/lib/flintwall/update/index-state.json"
	sleep 3
	out=$(cli /system/update install version=$GOOD check=yes ack=no-watchdog)
	wait_state failed 60 >/dev/null 2>&1
	echo "      install version= with the damaged index: $(echo "$out" | tr '\n' ' ' | cut -c1-300)"
	echo "      status: $(status | grep -a 'state\|index' | tr '\n' ' ' | cut -c1-400)"
	case "$out$(status)" in
	*"can't be read"* | *"damaged"*) pass "IPv$fam: install version= is refused, with the reason" ;;
	*) fail "IPv$fam: install version= was not refused for the damaged index: $out" ;;
	esac
	box "cp /var/tmp/index-state.good /var/lib/flintwall/update/index-state.json; rm /var/tmp/index-state.good"
	cli /system/update cancel >/dev/null 2>&1
	sleep 3
done
stop_serving "$pid4"
stop_serving "$pid6"
trap - EXIT

note "A-3152: verify deep=yes needs the update permission"
UPW="Upd-$(test_password)-x"
RDPW="Rd-$(test_password)-x"
admin 2>&1 <<EOF
/system/user/group add name=rdonly path-rules=/system:read login-channels=ssh
/system/user/group add name=updop path-rules=/system:read permissions=update login-channels=ssh
/system/user add name=rdu group=rdonly password="$RDPW" allowed-address=10.90.0.0/24,2001:db8:90::/64
/system/user add name=updu group=updop password="$UPW" allowed-address=10.90.0.0/24,2001:db8:90::/64
/commit confirm=5m message="update owed: users"
/confirm
EOF
sleep 10
as() { # <user> <password> <address> <CLI command>
	sleep 6
	PW_USER=$1 pw_ssh "$3" "$2" "$4" 2>&1
}
perm_text() { case "$1" in *"doesn't allow"* | *"doesn't have the"* | *E-PERM* | *"update"*"permission"*) return 0 ;; esac; return 1; }
for fam in 4 6; do
	addr=$BOX
	[ "$fam" = 6 ] && addr=$BOX6
	out=$(as rdu "$RDPW" "$addr" '/system/update verify deep=no')
	if perm_text "$out"; then fail "IPv$fam: control: the reader's verify deep=no was refused: $out"; else pass "IPv$fam: control: the reader's verify deep=no is not refused"; fi
	out=$(as rdu "$RDPW" "$addr" '/system/update verify deep=yes')
	if perm_text "$out"; then pass "IPv$fam: the reader's verify deep=yes is refused for permission"; else fail "IPv$fam: the reader's verify deep=yes was not refused for permission: $out"; fi
	out=$(as updu "$UPW" "$addr" '/system/update verify deep=yes')
	if perm_text "$out"; then fail "IPv$fam: control: the updater's verify deep=yes was refused: $out"; else pass "IPv$fam: control: the updater's verify deep=yes is not refused for permission"; fi
done

note "fw-update killed after TRIAL.EFI is written"
trial_lines() { box "mkdir -p /tmp/e$KA; flock /run/flintwall/esp.lock sh -c 'mount -t vfat -o ro,iocharset=iso8859-1 /dev/${KA}1 /tmp/e$KA && cat /tmp/e$KA/EFI/ZBM/TRIAL.EFI 2>/dev/null | grep -ac zbm.prefer; umount /tmp/e$KA'" 2>&1; }
box 'mount -o remount,exec /var/tmp'
efibin=$(box 'command -v efibootmgr')
box "cp $efibin /var/tmp/efibootmgr.real"
box "printf '%s\n' '#!/bin/sh' 'for a in \"\$@\"; do [ \"\$a\" = -C ] && { touch /var/tmp/shim-hit; sleep 45; echo \"efibootmgr: could not create the entry\" >&2; exit 1; }; done' 'exec /var/tmp/efibootmgr.real \"\$@\"' >/var/tmp/efibootmgr.shim; chmod 755 /var/tmp/efibootmgr.shim; mount --bind /var/tmp/efibootmgr.shim $efibin"
box 'rm -f /var/tmp/shim-hit'
check "control: TRIAL.EFI carries no trial line before" "0" "$(trial_lines)"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 300 ]; do
	[ "$(box 'ls /var/tmp/shim-hit 2>/dev/null | wc -l')" = 1 ] && break
	sleep 1
done
check "the arm reached the entry's creation" "1" "$(box 'ls /var/tmp/shim-hit 2>/dev/null | wc -l')"
check "TRIAL.EFI is written, with the trial's line (the fault's precondition)" "1" "$(trial_lines)"
killed=0
for pid in $(box 'pidof fw-update'); do
	case $(box "tr '\0' ' ' </proc/$pid/cmdline") in *fw-update*) box "kill -9 $pid"; killed=$((killed + 1)) ;; esac
done
check "a fw-update was killed" "1" "$([ $killed -ge 1 ] && echo 1 || echo 0)"
sleep 50
box "umount $efibin; rm -f /var/tmp/efibootmgr.shim /var/tmp/efibootmgr.real /var/tmp/shim-hit; mount -o remount,noexec /var/tmp"
check "control: the real efibootmgr is back" "ok" "$(box 'efibootmgr >/dev/null 2>&1 && echo ok')"
check "no trial entry exists" "" "$(trial_entry)"
check "and no BootNext" "" "$(bootnext)"
echo "    state after the kill: $(state)"
status | sed 's/^/      /'
expect_new_boot
box reboot >/dev/null 2>&1
wait_down 300 && wait_up 400
check "the box with TRIAL.EFI armed and no entry runs the old version" "$A" "$(root_now)"
check "and the default is still the old version" "$A" "$(bootfs_now)"
sleep 20
echo "    state after the restart: $(state)"
status | sed 's/^/      /'
out=$(cli /system/update cancel)
echo "      cancel: $(echo "$out" | tail -2 | tr '\n' ' ')"
case $(state) in failed*killed*) pass "the state keeps saying what happened: $(state)" ;; idle*) pass "the state ends idle" ;; *) fail "the state is $(state)" ;; esac
check "TRIAL.EFI is a copy of the normal menu again" "0" "$(trial_lines)"
check "the staged BE of $GOOD is not left behind" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
out=$(cli /system/update install file=$FILE check=yes ack=no-watchdog)
check_has "an install is accepted again" "rc=0" "$out"
wait_state idle 300 && pass "and ends" || fail "not idle: $(state)"

note "a read of the boot environment that fails at the boot's report is not 'gone'"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 400 && pass "armed with the trial's record open" || fail "not armed: $(state)"
box 'mount -o remount,exec /var/tmp'
zbin=$(box 'command -v zfs')
box "cp $zbin /var/tmp/zfs.real"
box "printf '%s\n' '#!/bin/sh' '[ -f /var/tmp/zfsfail ] && [ \"\$1\" = list ] && { echo \"zfs: cannot open: I/O error\" >&2; exit 1; }' 'exec /var/tmp/zfs.real \"\$@\"' >/var/tmp/zfs.shim; chmod 755 /var/tmp/zfs.shim; mount --bind /var/tmp/zfs.shim $zbin"
check_has "control: the shim is what runs when asked to fail" "I/O error" "$(box 'touch /var/tmp/zfsfail; zfs list 2>&1; rm -f /var/tmp/zfsfail')"
check_has "control: and the real zfs when not" "zroot" "$(box 'zfs list 2>&1 | head -3')"
recs=$(box 'ls /var/lib/flintwall/update')
box 'touch /var/tmp/zfsfail'
out=$(fwu boot-report 2>&1; echo rc=$?)
box 'rm -f /var/tmp/zfsfail'
echo "      the report with a failing zfs list: $(echo "$out" | tr '\n' ' ' | cut -c1-300)"
check_hasnt "the report did not call the boot environment gone" "is gone" "$out"
check_has "it says it could not tell, and leaves the record open" "left open" "$out"
check "the version is still the trial's: BE $B is on the box" "1" "$(box "zfs list -H -o name $B 2>/dev/null | wc -l")"
check "and its trial mark is still pending" "pending" "$(box "zfs get -H -o value org.flintwall:trial $B 2>/dev/null")"
box "umount $zbin; rm -f /var/tmp/zfs.shim /var/tmp/zfs.real /var/tmp/zfsfail; mount -o remount,noexec /var/tmp"
check "control: the real zfs is back" "ok" "$(box 'zfs list >/dev/null 2>&1 && echo ok')"
out=$(fwu boot-report 2>&1; echo rc=$?)
echo "      the same report with zfs working: $(echo "$out" | tr '\n' ' ' | cut -c1-300)"
fwu cancel >/dev/null 2>&1
wait_state idle 60 >/dev/null 2>&1 || true
echo "      state afterwards: $(state)"
box 'efibootmgr -q -N 2>/dev/null; true'


results

#!/bin/sh
# On an image (A-4071): an installed addon's state is something a trigger's condition may watch. The ddns
# addon (the project's own, signed with the development key) is installed and run on a fresh image; a trigger with a
# condition on its state commits (before the fix the commit was refused: the state was not watchable), and the trigger
# reads the addon's state and is true while it runs. Controls: a condition on a state it is not in reads false, and a
# condition on a field that is not watchable is refused. The addon uses no network here, so the run is not a case per
# family; the box is read over IPv4 and IPv6.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
need_checks 12
PASS_HASH=$(test_password_hash)
export PASS_HASH
BOX6=${BOX6:-2001:db8:90::11}
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
LABEL=r8-addon-trigger install_and_boot "mgmt-ipv6=$BOX6/64" || results
FWA=$WORK/addon-dev-test.fwa
[ -s "$FWA" ] || { fail "no $FWA: run-all.sh's binaries stage makes it"; results; }
UP=/var/lib/flintwall/upload/addon
fl() { box "flint $* 2>&1"; }
core_up() { _n=0; until fl get /system/identity | grep -q '"name"' || [ $_n -ge 45 ]; do sleep 2; _n=$((_n + 1)); done; }

note "the addon, uploaded, approved and run"
box "cat >$UP/ddns.fwa" <"$FWA"
out=$(fl /system/addon install file=ddns.fwa)
hash=$(echo "$out" | tr -d ' ,"' | sed -n 's/^approval-hash://p' | head -1)
[ -n "$hash" ] && pass "the preview gives an approval hash" || fail "no approval hash: $out"
out=$(fl /system/addon install file=ddns.fwa approve="$hash")
check_has "the approved install installs it" "installed:yes" "$(echo "$out" | tr -d ' ,"')"
sleep 5
core_up
box 'flint add /system/addon name=ddns disabled=no >/dev/null; flint commit message=addon 2>&1 | tail -2' >/dev/null
n=0
until [ "$(fl status /system/addon ddns | tr -d ' ,"' | sed -n 's/^state://p' | head -1)" = running ] || [ $n -ge 60 ]; do sleep 2; n=$((n + 1)); done
check "the addon runs" running "$(fl status /system/addon ddns | tr -d ' ,"' | sed -n 's/^state://p' | head -1)"

note "a trigger with a condition on the addon's state"
cs() { printf '%s\n' "$@" '/commit message="trigger on an addon" confirm=5m' '/confirm' | box 'flint 2>&1; echo rc=$?'; }
out=$(cs '/system/trigger add name=addon-running boot-grace=0s activate-after=0s clear-after=0s' \
	'/system/trigger/condition add trigger=addon-running object=/system/addon/ddns state=running' \
	'/system/trigger/action add trigger=addon-running when=on-activate type=log')
echo "$out" | tail -n 4 | cut -c1-240
check_has "the trigger on the addon's state commits" "rc=0" "$out"
check_hasnt "and is not refused as a field that cannot be watched" "E-TRIG-WATCH" "$out"
sleep 8
tt() { fl /system/trigger test "$1" | tr -d ' \\"'; } # the trigger's reading of its condition, without the JSON's quotes
st=$(tt addon-running)
echo "$st" | head -n 8 | cut -c1-200
check_has "the trigger reads the addon's state, running" "reading:running" "$st"
check_has "and is true while it runs" "true:true" "$st"
check_has "and the trigger is active" "state:active" "$st"
out=$(cs '/system/trigger add name=addon-failed boot-grace=0s activate-after=0s clear-after=0s' 	'/system/trigger/condition add trigger=addon-failed object=/system/addon/ddns state=failed' 	'/system/trigger/action add trigger=addon-failed when=on-activate type=log')
check_has "control: a condition on a state it is not in commits" "rc=0" "$out"
sleep 8
st=$(tt addon-failed)
echo "$st" | head -n 8 | cut -c1-200
check_has "control: that one reads the same state, running" "reading:running" "$st"
check_has "control: and is false, as the state is not failed" "true:false" "$st"
check_hasnt "control: and is not active" "state:active" "$st"
out=$(cs '/system/trigger add name=addon-signer boot-grace=0s activate-after=0s clear-after=0s' \
	'/system/trigger/condition add trigger=addon-signer object=/system/addon/ddns field=signer state=x' \
	'/system/trigger/action add trigger=addon-signer when=on-activate type=log')
echo "$out" | tail -n 3 | cut -c1-240
check_hasnt "control: a condition on a field that cannot be watched is refused" "rc=0" "$out"
check_has "IPv6, as the first user: the trigger's reading of the addon's state" "reading:running" "$(ADMIN_ADDR=$BOX6 admin '/system/trigger test addon-running' 2>&1 | tr -d ' \\"')"
results

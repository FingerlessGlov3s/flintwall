#!/bin/sh
# An update across the schema-8 split of static routes into /ip/route and /ipv6/route (T-IPSPLIT-OS77, A-5217, on a
# real image). The box is installed from an image built BEFORE the split (schema 5, version FROM) with an IPv6
# management address, and given, in the older words on /routing/route: a unicast route and a blackhole of each
# family, a disabled IPv6 blackhole that a trigger enables while an IPv4 route goes by eth1, and an IPv6 route with a
# failing check (so it is not in the kernel). It is updated to this build's release (GOOD, schema 8, through 7)
# through the product's own flow, and then:
#   on trial      each route is on its family's table with the id it had; the trigger's condition names /ip/route and
#                 its action /ipv6/route/<id>, and it still holds the blackhole; the check stays on its route; the
#                 kernel's routes are what they were on the older image, read the same way before and after;
#                 management over IPv6 reads /ipv6/route
#   revert        the older boot environment reads its own schema-5 config untouched
#   retry, keep   migrated again from where it was left; an SSH session over IPv6 to the management address, open
#                 across the keep and a commit to /ipv6/route, is not dropped; the same after a reboot
#   the new words an IPv6 destination on /ip/route and an IPv4 field on /ipv6/route are refused, and the IPv6 route on
#                 /ipv6/route is taken (control)
# Every expected value is written here from the decisions, not read from the box.
#
# Needs: a prepare of the OLD image as FROM (run-all.sh from a worktree of the older commit, built with VERSION=$FROM,
# then prepare), then the new commit's releases (the updates stage, GOOD) in $WORK/releases. Without the older image
# (the default run) it says so: FROM_IMAGE=1 says that the older image is there.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start
FROM=${FROM:-1.0.0}
GOOD=${GOOD:-1.1.0}
BOX6=${BOX6:-2001:db8:90::11}
need_checks 80
if [ -z "${FROM_IMAGE:-}" ]; then
	skipped "this test installs the image of a build from before the schema-8 route split; run it with FROM_IMAGE=1 after a prepare of that image"
fi
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM: run prepare with VERSION=$FROM"; results; }
REL=$WORK/releases
[ -s "$REL/lab.pub" ] && [ -s "$REL/flintwall-$GOOD-x86_64.fwi" ] || { fail "no $REL/lab.pub and flintwall-$GOOD-x86_64.fwi: run the updates stage"; results; }

note "a fresh install of the older image $FROM, with an IPv6 management address"
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" || results
A=zroot/ROOT/fw-$FROM
B=zroot/ROOT/fw-$GOOD
check "on $FROM, installed from its image" "$A" "$(root_now)"

STAGE=/var/lib/flintwall/staging
FILE=flintwall-$GOOD-x86_64.fwi
cli() { box "flint $* 2>&1; echo rc=\$?"; }
session() { box 'flint 2>&1; echo rc=$?'; }
state() { box 'flint status /system/update 2>&1' | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
wait_state() { # <state prefix> <seconds>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$2" ]; do
		case $(state) in "$1"*) return 0 ;; esac
		sleep 3
	done
	return 1
}
# get <path> <field> [where]: one field as the CLI prints it bare
get() { box "flint $1 get ${3:+where $3 }$2 2>&1" | tr -d '\r' | head -1; }
# ids <path>: the ids of a table's config rows, sorted, on one line
ids() { box "flint get $1 2>&1" | tr -d '\r' | sed -n 's/^ *"id": *"\([0-9A-Z]\{26\}\)".*/\1/p' | sort | tr '\n' ' ' | sed 's/ $//'; }
# idof <path> <comment>: the id of the row with that comment, from the JSON rows. The fields are in name order, so
# a row's comment comes before its id: both are taken inside one row's braces, in whichever order they come.
idof() { box "flint get $1 2>&1" | tr -d '\r' | awk -v c="$2" '
	/\{/ { depth++; if (depth == 2) { id = ""; hit = 0 } }
	depth == 2 && /"id":/ { v = $2; gsub(/[",]/, "", v); id = v }
	depth >= 2 && $0 ~ "\"comment\": *\"" c "\"" { hit = 1 }
	/\}/ { if (depth == 2 && hit) { print id; exit } depth-- }'; }
sorted() { tr ' ' '\n' | grep . | sort | tr '\n' ' ' | sed 's/ $//'; }
# kernel: what the kernel has for this test's routes, read the same way on every image. The checked route is absent
# (its check fails), so its line is the word absent; the trigger's blackhole is there while the trigger holds it.
kernel() {
	box 'ip -4 -o route show exact 198.51.100.0/24 | grep -o "via 10\.94\.0\.1 dev eth1"
ip -4 -o route show exact 203.0.113.0/24 | grep -o "^blackhole 203\.0\.113\.0/24"
ip -6 -o route show exact 2001:db8:100::/48 | grep -o "via 2001:db8:94::1 dev eth1"
ip -6 -o route show exact 2001:db8:200::/48 | grep -o "^blackhole 2001:db8:200::/48"
[ -z "$(ip -6 -o route show exact 2001:db8:300::/48)" ] && echo "2001:db8:300::/48 absent"' 2>&1 | tr -d '\r'
}

note "the config, in the older words: both families on /routing/route"
out=$(printf '%s\n' \
	'/interface/ethernet add default-name=eth1' \
	'/firewall/zone add name=lab interfaces=eth1' \
	'/ip/address add interface=eth1 address=10.94.0.11/24' \
	'/ip/address add interface=eth1 address=2001:db8:94::11/64 no-dad=yes' \
	'/ip/neighbor add interface=eth1 address=10.94.0.1 mac-address=02:00:5e:00:53:60' \
	'/ip/neighbor add interface=eth1 address=2001:db8:94::1 mac-address=02:00:5e:00:53:61' \
	'/routing/check add name=c6 type=icmp target=2001:db8:94::99 gateway=2001:db8:94::1 interval=1s fail-threshold=1 recover-threshold=1' \
	'/routing/route add dst-address=198.51.100.0/24 gateway=10.94.0.1 distance=5 comment=r4' \
	'/routing/route add dst-address=203.0.113.0/24 type=blackhole comment=b4' \
	'/routing/route add dst-address=2001:db8:100::/48 gateway=2001:db8:94::1 comment=r6' \
	'/routing/route add dst-address=2001:db8:200::/48 type=blackhole disabled=yes comment=b6' \
	'/routing/route add dst-address=2001:db8:300::/48 gateway=2001:db8:94::1 check=c6 comment=c6' \
	'/commit message="both families on /routing/route" acknowledge=W-BAK-1' | session)
echo "$out" | tail -6 | cut -c1-240
check_has "the older image commits both families on /routing/route" "rc=0" "$out"
check_hasnt "and nothing was refused" "E-" "$out"
B6=$(idof /routing/route b6)
note "the trigger's blackhole is $B6"
check "the blackhole's id is read" 1 "$(echo "$B6" | grep -c '^[0-9A-Z]\{26\}$')"
[ -n "$B6" ] || { fail "no id for the blackhole row"; results; }
out=$(printf '%s\n' \
	'/system/trigger add name=t77 boot-grace=0s activate-after=0s clear-after=0s' \
	'/system/trigger/condition add trigger=t77 object=/routing/route dst-address=198.51.100.0/24 via-interface=eth1' \
	"/system/trigger/action add trigger=t77 when=while-active type=enable object=/routing/route/$B6" \
	'/commit message="a trigger on routes" acknowledge=W-BAK-1' | session)
echo "$out" | tail -4 | cut -c1-240
check_has "the older image commits a trigger on a route that enables a route" "rc=0" "$out"
ROUTE_IDS=$(ids /routing/route)
note "older route ids: $ROUTE_IDS"
check "older: five route rows" 5 "$(echo "$ROUTE_IDS" | wc -w | tr -d ' ')"
sleep 8
KBEFORE=$(kernel)
printf '%s\n' "$KBEFORE" | sed 's/^/    older kernel: /'
check "older, the kernel: the four routes, the trigger's blackhole among them, and the checked one absent" 5 "$(printf '%s\n' "$KBEFORE" | grep -c .)"
check_has "older, the kernel: the trigger holds the IPv6 blackhole" "blackhole 2001:db8:200::/48" "$KBEFORE"
check_has "older, the kernel: the route with a failing check is out" "2001:db8:300::/48 absent" "$KBEFORE"

note "update to $GOOD (this build, schema 8), through the update flow"
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
box "cat >$STAGE/$FILE" <"$REL/$FILE"
printf '/system/update set reboot-delay=5s confirm=manual\n/commit message="update settings" acknowledge=W-BAK-1\n' | session | grep -q "rc=0" && pass "settings committed" || fail "update settings"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_has "install is accepted" "rc=0" "$out"
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
expect_new_boot
wait_down 200 && pass "the box went down after the delay" || fail "the box did not reboot"
wait_ssh 400 && pass "back up" || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "running $GOOD" "$B" "$(root_now)"
wait_state on-trial 120 && pass "on trial, waiting for keep" || fail "state is $(state), not on-trial"

# split <label>: the stored rows, the trigger and the kernel, as the decisions say
split() {
	_l=$1
	_v4=$(box 'flint /ip/route print 2>&1')
	_v6=$(box 'flint /ipv6/route print 2>&1')
	check_has "$_l: the IPv4 route is on /ip/route" "198.51.100.0/24" "$_v4"
	check_has "$_l: the IPv4 blackhole is on /ip/route" "203.0.113.0/24" "$_v4"
	check_hasnt "$_l: no IPv6 route is on /ip/route" "2001:db8:" "$_v4"
	check_has "$_l: the IPv6 route is on /ipv6/route" "2001:db8:100::/48" "$_v6"
	check_has "$_l: the IPv6 blackhole is on /ipv6/route" "2001:db8:200::/48" "$_v6"
	check_has "$_l: the checked IPv6 route is on /ipv6/route" "2001:db8:300::/48" "$_v6"
	check_hasnt "$_l: and no IPv4 route is (control: the table is not both)" "198.51.100.0" "$_v6"
	check "$_l: the routes keep their ids" "$ROUTE_IDS" "$(printf '%s %s\n' "$(ids /ip/route)" "$(ids /ipv6/route)" | sorted)"
	check "$_l: the IPv6 blackhole is the trigger's, by its id" "$B6" "$(idof /ipv6/route b6)"
	check "$_l: the IPv4 route keeps its distance" 5 "$(get /ip/route distance comment=r4)"
	check "$_l: the checked route keeps its check" c6 "$(get /ipv6/route check comment=c6)"
	check "$_l: the trigger's condition names IPv4's table" /ip/route "$(get /system/trigger/condition object trigger=t77)"
	check "$_l: the trigger's action names the route on IPv6's table" "/ipv6/route/$B6" "$(get /system/trigger/action object trigger=t77)"
	check_has "$_l: the trigger is active" "state:active" "$(box 'flint /system/trigger test t77 2>&1' | tr -d ' \\"\r')"
	_k=$(kernel)
	check "$_l, the kernel: the routes as on the older image" "$KBEFORE" "$_k"
	check_has "$_l: management over IPv6 reads /ipv6/route, as the first user" "2001:db8:100::/48" "$(ADMIN_ADDR=$BOX6 admin '/ipv6/route print' 2>&1 | tr -d '\r')"
}
note "on trial"
split "on trial"

note "revert: the older boot environment reads its own schema-5 config, untouched"
expect_new_boot
out=$(cli /system/update revert)
check_has "revert is accepted" "rc=0" "$out"
wait_down 200 || fail "no reboot for the revert"
wait_ssh 400 || { fail "no SSH after the revert"; results; }
wait_settled 120
check "back on $FROM" "$A" "$(root_now)"
_r=$(box 'flint /routing/route print 2>&1')
check_has "reverted: the IPv4 route on /routing/route" "198.51.100.0/24" "$_r"
check_has "reverted: the IPv6 route on /routing/route" "2001:db8:100::/48" "$_r"
check "reverted: the route ids" "$ROUTE_IDS" "$(ids /routing/route)"
check "reverted: the trigger's action, in the older words" "/routing/route/$B6" "$(get /system/trigger/action object trigger=t77)"
sleep 8
check "reverted, the kernel: as before" "$KBEFORE" "$(kernel)"

note "retry: the older config is migrated again, from where it was left"
out=$(cli /system/update retry)
check_has "retry is accepted" "rc=0" "$out"
wait_state armed 300 && pass "retry armed" || fail "retry did not arm: $(state)"
expect_new_boot
wait_down 200 || fail "no reboot for the retry"
wait_ssh 400 || { fail "no SSH after the retry"; results; }
wait_settled 120
check "running $GOOD again" "$B" "$(root_now)"
wait_state on-trial 120 && pass "on trial again" || fail "state is $(state), not on-trial"
split "second trial"

note "keep, with an SSH session over IPv6 open across it and across a commit to /ipv6/route"
SESS=$WORK/routesplit-session6.out
rm -f "$SESS"
ssh $SSH_OPTS "root@$BOX6" 'echo opened; sleep 75; echo still-open' >"$SESS" 2>&1 &
SESS_PID=$!
sleep 5
check_has "the session over IPv6 is open" "opened" "$(cat "$SESS" 2>/dev/null)"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 200 ]; do
	case $(state) in idle*) break ;; esac
	sleep 5
done
check "idle after keep" idle "$(state)"
out=$(printf '%s\n' '/ipv6/route add dst-address=2001:db8:400::/48 type=blackhole comment=after-keep' '/commit message="an IPv6 route, after keep" acknowledge=W-BAK-1' | session)
check_has "a commit to /ipv6/route goes through" "rc=0" "$out"
check_has "the kernel takes it" "blackhole 2001:db8:400::/48" "$(box 'ip -6 -o route show exact 2001:db8:400::/48' | tr -d '\r')"
wait "$SESS_PID"
check_has "the session over IPv6 was not dropped" "still-open" "$(cat "$SESS" 2>/dev/null)"
out=$(printf '%s\n' '/ipv6/route remove where comment=after-keep' '/commit message="the route after keep, removed" acknowledge=W-BAK-1' | session)
check_has "and it is removed" "rc=0" "$out"
check "and the kernel lets it go" "" "$(box 'ip -6 -o route show exact 2001:db8:400::/48' | tr -d '\r')"

reboot_box "after keep"
wait_ssh 300 || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "still $GOOD" "$B" "$(root_now)"
sleep 8
split "after keep and a reboot"

note "the new words: each table takes only its own family"
out=$(printf '%s\n' '/ip/route add dst-address=2001:db8:500::/48 type=blackhole' '/commit message="IPv6 on the IPv4 table"' | session)
echo "$out" | grep -a "IPv4" | head -2 | cut -c1-200 | sed 's/^/    /'
check_has "an IPv6 destination on /ip/route is refused, and says it wants IPv4" "must be an IPv4" "$out"
check_hasnt "and is not in the table" "2001:db8:500::" "$(box 'flint /ip/route print 2>&1')"
out=$(printf '%s\n' '/ipv6/route add dst-address=2001:db8:500::/48 type=blackhole tos=16' '/commit message="an IPv4 field on the IPv6 table"' | session)
check_hasnt "an IPv4 field (tos) on /ipv6/route is refused" "rc=0" "$out"
out=$(printf '%s\n' '/ipv6/route add dst-address=2001:db8:500::/48 type=blackhole' '/commit message="IPv6 on its own table" acknowledge=W-BAK-1' | session)
check_has "control: the same route on /ipv6/route is taken" "rc=0" "$out"
check_has "and the kernel has it" "blackhole 2001:db8:500::/48" "$(box 'ip -6 -o route show exact 2001:db8:500::/48' | tr -d '\r')"
results

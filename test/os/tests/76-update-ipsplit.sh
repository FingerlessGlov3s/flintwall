#!/bin/sh
# An update across the schema-7 split of the IP tables into /ip and /ipv6 (T-IPSPLIT-OS, A-5211 to A-5229, D-04, on a real
# image). The box is installed from an image built BEFORE the split (schema 5, version FROM) with an IPv6 management
# address, and given an address and a static neighbour of each family on eth1, global settings of both families and an
# eth1 row of per-interface settings of both families, all in the older words. It is updated to this build's release
# (GOOD, schema 7) through the product's own flow, and then:
#   on trial      each address and neighbour is on its family's table, with the ids it had; the global and the
#                 per-interface settings are on their family's table under the new names, the per-interface values
#                 that both families have (return-path, domain) on both rows; the kernel's addresses, neighbours and
#                 sysctls are what they were on the older image, read the same way before and after; management over
#                 IPv6 answers
#   revert        the older boot environment reads its own schema-5 config untouched
#   retry, keep   migrated again from where it was left; an SSH session over IPv6 to the management address, open
#                 across the keep and a commit to the IPv6 settings, is not dropped; the same after a reboot
#   the new words an IPv6 address on /ip/address is refused and the same address on /ipv6/address is taken (control)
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
	skipped "this test installs the image of a build from before the schema-7 IP split; run it with FROM_IMAGE=1 after a prepare of that image"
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
ACK=W-BAK-1,W-UPDATE-TRIAL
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
# ids <path>: the ids of a table's rows, sorted, on one line
ids() { box "flint get $1 2>&1" | tr -d '\r' | sed -n 's/^ *"id": *"\([0-9A-Z]\{26\}\)".*/\1/p' | sort | tr '\n' ' ' | sed 's/ $//'; }
# kernel: what the kernel has for this test's rows, read the same way on every image. The values are the ones the
# config below sets, so a reading of the defaults (nothing applied) differs from it.
kernel() {
	box 'ip -4 -o addr show dev eth1 | grep -o "inet 10\.93\.0\.11/24"
ip -6 -o addr show dev eth1 | grep -o "inet6 2001:db8:93::11/64"
ip -4 neigh show 10.93.0.50 dev eth1 | grep -o "lladdr 02:00:5e:00:53:50 PERMANENT"
ip -6 neigh show 2001:db8:93::50 dev eth1 | grep -o "lladdr 02:00:5e:00:53:51 PERMANENT"
for k in net.ipv4.conf.eth1.rp_filter net.ipv6.conf.eth1.hop_limit net.ipv6.icmp.ratelimit net.ipv6.conf.eth1.mtu \
	net.ipv4.neigh.eth1.base_reachable_time_ms net.ipv6.neigh.eth1.base_reachable_time_ms \
	net.ipv4.neigh.default.gc_thresh1 net.ipv6.neigh.default.gc_thresh1; do echo "$k=$(sysctl -n $k)"; done' 2>&1 | tr -d '\r'
}

note "the config, in the older words: both families in /ip"
out=$(printf '%s\n' \
	'/interface/ethernet add default-name=eth1' \
	'/firewall/zone add name=lab interfaces=eth1' \
	'/ip/address add interface=eth1 address=10.93.0.11/24' \
	'/ip/address add interface=eth1 address=2001:db8:93::11/64 no-dad=yes' \
	'/ip/neighbor add interface=eth1 address=10.93.0.50 mac-address=02:00:5e:00:53:50' \
	'/ip/neighbor add interface=eth1 address=2001:db8:93::50 mac-address=02:00:5e:00:53:51' \
	'/ip/settings set ipv6-hop-limit=63 icmp-ipv6-rate-limit=200 ipv4-neighbor-gc-thresh1=1100 ipv6-neighbor-gc-thresh1=1200' \
	'/ip/settings/interface add interface=eth1 rp-filter=strict ipv6-mtu=1400 arp-timeout=40s return-path=routes domain=lan.example.net' \
	'/commit message="both families in /ip" acknowledge=W-BAK-1' | session)
echo "$out" | tail -6 | cut -c1-240
check_has "the older image commits both families in /ip" "rc=0" "$out"
check_hasnt "and nothing was refused" "E-" "$out"
check "older: ipv6-hop-limit" 63 "$(get /ip/settings ipv6-hop-limit)"
check "older: the eth1 row's ipv6-mtu" 1400 "$(get /ip/settings/interface ipv6-mtu interface=eth1)"
ADDR_IDS=$(ids /ip/address)
NEIGH_IDS=$(ids /ip/neighbor)
note "older ids: addresses $ADDR_IDS; neighbours $NEIGH_IDS"
sleep 5
KBEFORE=$(kernel)
printf '%s\n' "$KBEFORE" | sed 's/^/    older kernel: /'
check "older, the kernel: every row and value of the config is there (8 sysctls, 2 addresses, 2 neighbours)" 12 "$(printf '%s\n' "$KBEFORE" | grep -c .)"
check_has "older, the kernel: rp_filter strict on eth1" "net.ipv4.conf.eth1.rp_filter=1" "$KBEFORE"
check_has "older, the kernel: the IPv6 MTU" "net.ipv6.conf.eth1.mtu=1400" "$KBEFORE"
check_has "older, the kernel: the IPv6 neighbour timeout" "net.ipv6.neigh.eth1.base_reachable_time_ms=40000" "$KBEFORE"

note "update to $GOOD (this build, schema 7), through the update flow"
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

# split <label>: the stored rows and the kernel, as the decisions say
split() {
	_l=$1
	check_has "$_l: the IPv4 address is on /ip/address" "10.93.0.11/24" "$(box 'flint /ip/address print 2>&1')"
	check_hasnt "$_l: the IPv6 address is not on /ip/address" "2001:db8:93::11" "$(box 'flint /ip/address print 2>&1')"
	check_has "$_l: the IPv6 address is on /ipv6/address" "2001:db8:93::11/64" "$(box 'flint /ipv6/address print 2>&1')"
	check_hasnt "$_l: and the IPv4 one is not (control: the table is not both)" "10.93.0.11" "$(box 'flint /ipv6/address print 2>&1')"
	check "$_l: the addresses keep their ids" "$ADDR_IDS" "$(printf '%s %s\n' "$(ids /ip/address)" "$(ids /ipv6/address)" | tr ' ' '\n' | grep . | sort | tr '\n' ' ' | sed 's/ $//')"
	check "$_l: the IPv6 address keeps no-dad" yes "$(get /ipv6/address no-dad address=2001:db8:93::11/64)"
	check_has "$_l: the IPv4 neighbour is on /ip/neighbor" "10.93.0.50" "$(box 'flint /ip/neighbor print 2>&1')"
	check_has "$_l: the IPv6 neighbour is on /ipv6/neighbor" "2001:db8:93::50" "$(box 'flint /ipv6/neighbor print 2>&1')"
	check_hasnt "$_l: and not on /ip/neighbor" "2001:db8:93::50" "$(box 'flint /ip/neighbor print 2>&1')"
	check "$_l: the neighbours keep their ids" "$NEIGH_IDS" "$(printf '%s %s\n' "$(ids /ip/neighbor)" "$(ids /ipv6/neighbor)" | tr ' ' '\n' | grep . | sort | tr '\n' ' ' | sed 's/ $//')"
	check "$_l: /ipv6/settings hop-limit (was ipv6-hop-limit)" 63 "$(get /ipv6/settings hop-limit)"
	check "$_l: /ipv6/settings icmp-rate-limit (was icmp-ipv6-rate-limit)" 200 "$(get /ipv6/settings icmp-rate-limit)"
	check "$_l: /ip/settings neighbor-gc-thresh1 (was ipv4-)" 1100 "$(get /ip/settings neighbor-gc-thresh1)"
	check "$_l: /ipv6/settings neighbor-gc-thresh1 (was ipv6-)" 1200 "$(get /ipv6/settings neighbor-gc-thresh1)"
	check "$_l: /ip/settings icmp-rate-limit stays IPv4's default (control: the IPv6 value did not land here)" 1000 "$(get /ip/settings icmp-rate-limit)"
	check "$_l: the eth1 IPv4 row keeps rp-filter" strict "$(get /ip/settings/interface rp-filter interface=eth1)"
	check "$_l: the eth1 IPv6 row has mtu (was ipv6-mtu)" 1400 "$(get /ipv6/settings/interface mtu interface=eth1)"
	check "$_l: return-path is on both rows" "routes routes" "$(get /ip/settings/interface return-path interface=eth1) $(get /ipv6/settings/interface return-path interface=eth1)"
	check "$_l: domain is on both rows" "lan.example.net lan.example.net" "$(get /ip/settings/interface domain interface=eth1) $(get /ipv6/settings/interface domain interface=eth1)"
	check_has "$_l: the IPv6 row has the neighbour timeout (arp-timeout's IPv6 half)" "40" "$(get /ipv6/settings/interface neighbor-timeout interface=eth1)"
	_k=$(kernel)
	check "$_l, the kernel: addresses, neighbours and sysctls as on the older image" "$KBEFORE" "$_k"
	check "$_l, the kernel: a new IPv6 knob is at the kernel's default (auto_flowlabels)" 1 "$(box 'sysctl -n net.ipv6.auto_flowlabels' | tr -d '\r')"
	check_has "$_l: management over IPv6 answers, as the first user" "lan.example.net" "$(ADMIN_ADDR=$BOX6 admin '/ipv6/settings/interface get where interface=eth1 domain' 2>&1 | tr -d '\r')"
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
check_has "reverted: both addresses on /ip/address" "2001:db8:93::11/64" "$(box 'flint /ip/address print 2>&1')"
check "reverted: ipv6-hop-limit, in the older words" 63 "$(get /ip/settings ipv6-hop-limit)"
check "reverted: the eth1 row's ipv6-mtu" 1400 "$(get /ip/settings/interface ipv6-mtu interface=eth1)"
check "reverted: the address ids" "$ADDR_IDS" "$(ids /ip/address)"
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

note "keep, with an SSH session over IPv6 open across it and across a commit to the IPv6 settings"
SESS=$WORK/ipsplit-session6.out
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
out=$(printf '%s\n' '/ipv6/settings set hop-limit=62' '/commit message="an IPv6 setting, after keep" acknowledge=W-BAK-1' | session)
check_has "a commit to /ipv6/settings goes through" "rc=0" "$out"
check "the kernel takes it on eth1" 62 "$(box 'sysctl -n net.ipv6.conf.eth1.hop_limit' | tr -d '\r')"
wait "$SESS_PID"
check_has "the session over IPv6 was not dropped" "still-open" "$(cat "$SESS" 2>/dev/null)"
out=$(printf '%s\n' '/ipv6/settings set hop-limit=63' '/commit message="hop-limit back" acknowledge=W-BAK-1' | session)
check_has "and back to 63" "rc=0" "$out"

reboot_box "after keep"
wait_ssh 300 || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "still $GOOD" "$B" "$(root_now)"
split "after keep and a reboot"

note "the new words: each table takes only its own family"
out=$(printf '%s\n' '/ip/address add interface=eth1 address=2001:db8:93::99/64' '/commit message="IPv6 on the IPv4 table"' | session)
echo "$out" | grep -a "IPv4" | head -2 | cut -c1-200 | sed 's/^/    /'
check_has "an IPv6 address on /ip/address is refused, and says it wants IPv4" "must be an IPv4" "$out"
check_hasnt "and is not in the table" "2001:db8:93::99" "$(box 'flint /ip/address print 2>&1')"
out=$(printf '%s\n' '/ipv6/address add interface=eth1 address=2001:db8:93::99/64 no-dad=yes' '/commit message="IPv6 on its own table" acknowledge=W-BAK-1' | session)
check_has "control: the same address on /ipv6/address is taken" "rc=0" "$out"
check_has "and the kernel has it" "2001:db8:93::99/64" "$(box 'ip -6 -o addr show dev eth1' | tr -d '\r')"
results

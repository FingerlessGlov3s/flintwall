#!/bin/sh
# An update whose trial reboots the box onto another leased address.
# The box is installed as usual (static management address on port 1, reached on IPv4 and IPv6 throughout), and
# its second port has a DHCP client (a server on the runner holds it to one address, by the port's
# hardware address). sshd listens on the port's addresses (listen-address names the port row) and on the management
# address, so the update's record names a socket on the leased address, port 22.
#   A. the lease moves across the trial's reboot (the server gives another address): the recorded socket is no
#      longer on the box, sshd listens on the new address, the management check finds management there and the
#      trial commits. Controls: the record names the first address; the first address is gone after the boot and
#      nothing answers there; the second is on the box.
#   B. the lease lost: a static address beside the leased one on the port, then no server answers at the next
#      boot. The trial fails and the box returns to the version before. It fails on the DHCP client's own check
#      (a client that was bound must be bound again), which comes first, so the own deny case (the static
#      address, which the record names too, must not stand in for the lost lease) is not isolated here: only
#      the unit test holds it. Control: the same box with the lease moved (A) commits.
# Option 26 is an IPv4 option, and the leases are IPv4: the box's IPv6 management address is the control for the box
# being up, and the update's state is read over it.
# Needs the releases test 19 does (run-all.sh's updates stage).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
need_checks 20

RV=${RUNNER_VLAN_DEV:-vmbr902}
L1=10.97.0.50
L2=10.97.0.51
SA=10.97.0.31
MAC=$(mac_of net1)
dm_stop() {
	if [ -s $WORK/p9lm.spawn ] && ps -o args= -p "$(cat $WORK/p9lm.spawn)" 2>/dev/null | grep -q dnsmasq; then kill "$(cat $WORK/p9lm.spawn)"; fi
	rm -f $WORK/p9lm.spawn
	sleep 1
}
dm_start() { # <address the box is given>
	dm_stop
	dnsmasq --conf-file=/dev/null --port=0 --no-daemon --interface=$RV --bind-interfaces --except-interface=lo \
		--dhcp-range=10.97.0.200,10.97.0.210,10m --dhcp-host="$MAC,$1" \
		--dhcp-leasefile=$WORK/p9lm.leases --log-dhcp >$WORK/p9lm.log 2>&1 &
	echo $! >$WORK/p9lm.spawn
	sleep 2
}
trap 'dm_stop; ip addr del 10.97.0.1/24 dev $RV 2>/dev/null; vm_unlock' EXIT
cs() { # <message> <line>...: the lines and a commit that is confirmed, with the acknowledgements it asks for
	_msg=$1
	shift
	_try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\"" '/confirm' | session)
	_ack=$(echo "$_try" | sed -n 's/.*\/commit acknowledge=\([A-Za-z0-9,-]*\).*/\1/p' | head -1)
	if [ -n "$_ack" ]; then _try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\" acknowledge=$_ack" '/confirm' | session); fi
	echo "$_try"
}
# The "management" list of every record the update keeps, whole: each file's list from its "management" key to
# the closing bracket, with the file's name. (It was the first 8 lines after the key, 24 in all, which cut a long
# list, and mixed in the lines of older files.)
mgmt_record() { box 'for f in $(grep -rl "\"management\"" /var/lib/flintwall/update 2>/dev/null); do echo "== $f"; awk "/\"management\"/ { on = 1 } on { print } on && /\]/ { on = 0 }" $f; done'; }

note "the runner's side: an address on the second port's bridge and a DHCP server that holds the box's second port to $L1"
rm -f $WORK/p9lm.leases
ip addr replace 10.97.0.1/24 dev $RV
dm_start $L1
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image"; results; }
fresh_install "module-lock=no" || results
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null || fail "trust-key"
put "$FILE"
settings "/system/update set reboot-delay=45s confirm=auto" >/dev/null

note "the second port, its DHCP client, and sshd on its addresses and the management address"
VP=$(box "ip -o link | awk -F': ' -v m=$MAC '\$0 ~ m { print \$2 }' | head -1")
echo "    the second port on the box: $VP"
box "ip link set $VP up"
out=$(cs "a port with a lease" "/ip/dhcp-client add interface=$VP add-default-route=no" "/system/service/ssh set listen-address=$VP,$BOX,$BOX6")
echo "      $(echo "$out" | tail -3 | tr '\n' ' ' | cut -c1-300)"
check_has "the port, the client and sshd's addresses are committed" "rc=0" "$out"
t=$(date +%s)
until box "ip -4 addr show dev $VP 2>/dev/null" | grep -q "inet $L1" || [ $(($(date +%s) - t)) -gt 90 ]; do sleep 3; done
check_has "the port leased $L1" "$L1" "$(box "ip -4 addr show dev $VP 2>&1")"
sleep 5
check_has "sshd listens on the leased address" "$L1:22" "$(box 'ss -H -ltn')"
check_has "and on the management address" "$BOX:22" "$(box 'ss -H -ltn')"
check_hasnt "control: it is not on every address" "0.0.0.0:22" "$(box 'ss -H -ltn')"

note "A. armed on $L1; the server gives $L2 from now on"
cli /system/update install file=$FILE ack=no-watchdog >/dev/null
wait_state armed 300 && pass "armed" || { fail "not armed: $(state)"; results; }
rec=$(mgmt_record)
echo "$rec" | sed 's/^/      /'
check_has "the record names the leased address as a management socket" "$L1:22" "$rec"
dm_stop
rm -f $WORK/p9lm.leases
dm_start $L2
expect_new_boot
wait_down 300 && pass "the box rebooted into the trial" || fail "no reboot"
wait_up 500 && pass "and answers on its management address" || { fail "no answer on $BOX"; results; }
sleep 15
check_has "the port holds the second address" "$L2" "$(box "ip -4 addr show dev $VP 2>&1")"
check_hasnt "and not the first" "$L1" "$(box "ip -4 addr show dev $VP 2>&1")"
check_has "sshd listens on the second" "$L2:22" "$(box 'ss -H -ltn')"
check_hasnt "and no more on the first" "$L1:22" "$(box 'ss -H -ltn')"
check "running $GOOD" "$B" "$(root_now)"
wait_state idle 500 && pass "the trial ended" || fail "the trial did not end: $(state)"
check "$GOOD is the default (committed, not rolled back)" "$B" "$(bootfs_now)"
echo "$(history | head -3 | cut -c1-120)" | sed 's/^/      /'
check_has "the history says the trial committed" " committed " "$(history | head -3)"
check_has "the same state is read over IPv6" "STATE" "$(status6)"

note "B. a static address beside the lease, and the lease lost across the reboot"
out=$(cs "a static address beside the lease" "/ip/address add interface=$VP address=$SA/24")
check_has "the static address is committed" "rc=0" "$out"
sleep 8
check_has "sshd listens on the leased address" "$L2:22" "$(box 'ss -H -ltn')"
check_has "and on the static one" "$SA:22" "$(box 'ss -H -ltn')"
dm_stop
BE=/system/update/boot-environment
out=$(cli $BE activate fw-$FROM)
check_has "activating $FROM through a trial is accepted" "rc=0" "$out"
wait_state armed 200 && pass "armed, with no server to answer at the next boot" || { fail "not armed: $(state)"; results; }
rec=$(mgmt_record)
check_has "the record names the leased address" "$L2:22" "$rec"
check_has "and the static one" "$SA:22" "$rec"
expect_new_boot
wait_down 300 && wait_up 500 && pass "the box is up on its management address" || { fail "no answer on $BOX"; results; }
sleep 10
check "control: the port holds no lease now" "0" "$(box "ip -4 addr show dev $VP 2>/dev/null | grep -c 'inet $L2/'")"
echo "    on the trial: running $(root_now)"
# the trial's management check fails (the leased socket is gone, the only other :22 on that family is a recorded one), and the box goes back
expect_new_boot
wait_up 700 && pass "the box came back again (the trial did not stay)" || fail "no second boot"
check "and runs $GOOD (the version before the activation)" "$B" "$(root_now)"
sleep 10
echo "$(history | head -3 | cut -c1-300)" | sed 's/^/      /'
echo "state: $(state)"
case "$(state)" in
*"health check dhcp"*) pass "the trial was reverted, on the DHCP client's own check (the lease is lost)" ;;
*anagement*) pass "the trial was reverted, on the management check" ;;
*reverted* | *failed*) fail "the trial ended for a reason that is neither: $(state)" ;;
*) fail "the trial did not end as a failure: $(state)" ;;
esac

results

#!/bin/sh
# T-HA-3: a rolling update of a pair by update-pair, on two real boxes: A (VMID, BOX) and B (VMID_B, BOX_B).
#   - an abort at each step that lasts long enough to abort in (update-peer, peer-ready, soak; fetch and send
#     take under a second from the runner's mirror, so an abort meant for them lands later): the freeze is lifted on both
#     boxes, nothing is half done, and a commit afterwards works and replicates (the control for the freeze);
#   - the whole procedure: B updated first, the failover, the soak, then A, both on $GOOD at the end;
#   - the revert of the second box: an index that offers a release whose kernel panics; B reverts by itself,
#     the pair is left on mixed versions with the alarm, and A is not touched.
# And T-HA-8 on real boxes: B reverted to the older version refuses A's newer tree (E-HA-52) and
# resync-config brings it back once B runs the newer version again (the schema half in a namespace is
# TestHASchemaOlderBoxRefusesNewerTree).
#
# The second box is VM $VMID_B (a clone of the first, A-1748), installed by this test from the same image as
# the first, on the management network at $BOX_B (10.90.0.12). Both boxes get two NICs for the pair: the sync link
# on its own VLAN ($SYNC_NET, vmbr905 in LAB_NETS: VLAN 2134) as $SYNC_IF (eth1), and the VRRP segment ($VRRP_NET,
# VLAN 2132) as $VRRP_IF (eth2), and the first box's own NICs are put back at the end. The runner is the boxes'
# time source, as in test 32, so the precheck's clock-skew limit holds, and keep-versions is above the number of
# installs of the new release the aborts make, so the old release is still there to go back to.
# Without VMID_B the test says so and ends.
#
# PAIR_ONLY=mixed (A-3722, T-HA-8 on two real images with two schemas): A is installed from the current image and B
# from an OLDER image, whose ISO is OLD_ISO in the ISO store's name (the runner's file $ISO_DIR/$OLD_ISO is uploaded
# first; build it from the older commit, as test 59's image is built). B reads schema 3 and A schema 4, so B
# refuses A's tree with E-HA-52 and A reads B's refusal as such; resync-config on B is refused the same way; then B
# is updated to this build's release (GOOD) and takes the tree. The pair's sync link is IPv4 by default and IPv6 with
# SYNC_FAMILY=6 (its own addresses on the sync NIC): run both. The positive control is the same pair on two current
# images, which is this test's ordinary run (B takes A's tree, "B takes the tree when the schemas are the same").
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
VMID_B=${VMID_B:-}
BOX_B=${BOX_B:-10.90.0.12}
BOX6_B=${BOX6_B:-2001:db8:90::12}
SYNC_NET=${SYNC_NET:-vmbr905}
VRRP_NET=${VRRP_NET:-vmbr903}
SYNC_IF=${SYNC_IF:-eth1}
SYNC_A=${SYNC_A:-203.0.113.1}
SYNC_B=${SYNC_B:-203.0.113.2}
SYNC_PLEN=30
if [ "${SYNC_FAMILY:-4}" = 6 ]; then
	SYNC_A=${SYNC6_A:-2001:db8:905::1}
	SYNC_B=${SYNC6_B:-2001:db8:905::2}
	SYNC_PLEN=64
fi
# Not a pass: the verdict does not count a skipped test as one.
[ -n "$VMID_B" ] || skipped "T-HA-3 and T-HA-8 on real boxes need the second OS-test box (set VMID_B, A-1748)"
# The full run's floor; the mixed-schema half below states its own.
need_checks 35
# Leaves the status of its call for box_failed, as box does: a check on the second box that expects nothing
# does not pass on a failed ssh call.
boxb() {
	ssh $SSH_OPTS "root@$BOX_B" "$@"
	_boxb_rc=$?
	box_note_rc "$_boxb_rc"
	return "$_boxb_rc"
}
rootb() { boxb "awk '\$2 == \"/\" { print \$1 }' /proc/mounts"; }
HA=/system/ha
PORT=${MIRROR_PORT:-8761}
PORTBAD=${MIRROR_PORTBAD:-8762}

# The runner as the boxes' time source, on IPv4, as test 32 does (its own chronyd, apart from the runner's client).
UP=/run/fw-clock-up-47
orig_net1_a=
cleanup47() {
	stop_serving "${pid:-}"
	stop_serving "${pidbad:-}"
	[ -s $UP/pid ] && kill "$(cat $UP/pid)" 2>/dev/null
	rm -rf $UP
	nft delete table inet fw47 2>/dev/null
	# The first box's own NICs again (the test networks are shared with the other tests), and the second box off.
	if [ -n "$orig_net1_a" ]; then
		qm stop "$VMID" >/dev/null 2>&1
		wait_stopped 30
		qm set "$VMID" --net1 "$orig_net1_a" --delete net2 >/dev/null 2>&1
	fi
	qm stop "$VMID_B" >/dev/null 2>&1
	( VMID=$VMID_B; serial_stop )
	vm_unlock
}
trap cleanup47 EXIT
# The networks this test moves the boxes onto must be known before any box is touched: with one missing from
# LAB_NETS, lab_bridge says so and qm set gets a NIC with no bridge, which the next install of the box then
# fails on. LAB_NETS is read by run-all.sh's sync, which writes the runner's lab.env.
for _n in $SYNC_NET $VRRP_NET vmbr902; do
	lab_bridge "$_n" >/dev/null 2>&1 || {
		fail "$_n is not in LAB_NETS: add it to the set's LAB_NETS and run the sync stage again, as this test needs it"
		results
	}
done
# A box a failed run left with a NIC on no bridge (or the pair's second NIC) is put back on the lab network
# first: a box with a NIC that has no bridge fails to start, so fresh_install would fail on it.
for _v in $VMID $VMID_B; do
	_n1=$(qm config "$_v" | sed -n 's/^net1: //p')
	_n2=$(qm config "$_v" | sed -n 's/^net2: //p')
	if [ -n "$_n1" ] && ! echo "$_n1" | grep -q 'bridge='; then
		note "VM $_v had net1 on no bridge ($_n1): put back on the lab network"
		qm stop "$_v" >/dev/null 2>&1
		qm set "$_v" --net1 "virtio,$(lab_bridge vmbr902)" >/dev/null || fail "VM $_v: net1 could not be put back"
	fi
	if [ -n "$_n2" ] && ! echo "$_n2" | grep -q 'bridge='; then
		note "VM $_v had net2 on no bridge ($_n2): removed"
		qm stop "$_v" >/dev/null 2>&1
		qm set "$_v" --delete net2 >/dev/null || fail "VM $_v: net2 could not be removed"
	fi
done
mkdir -p $UP && chmod 750 $UP && chown chrony:chrony $UP
cat >$UP/chrony.conf <<EOF2
pidfile $UP/pid
bindcmdaddress $UP/sock
cmdport 0
bindaddress $HOST4
local stratum 3
allow all
driftfile $UP/drift
EOF2
chronyd -x -f $UP/chrony.conf -l $UP/log
sleep 2
check "the runner serves time to the boxes" 1 "$([ -s $UP/pid ] && kill -0 "$(cat $UP/pid)" 2>/dev/null && echo 1)"

fresh_install || results
note "box B (VM $VMID_B) from the same image"
outb=$( (
	VMID=$VMID_B
	BOX=$BOX_B
	BOX6=$BOX6_B
	LOG=$WORK/serial-$VMID_B.log
	FIFO=$WORK/serial-$VMID_B.fifo
	ANSWER_HOSTNAME=fw-test-b
	if [ "${PAIR_ONLY:-}" = mixed ]; then
		[ -s "$ISO_DIR/${OLD_ISO:-none}" ] || { echo "FAIL: PAIR_ONLY=mixed needs OLD_ISO, the older image's ISO in $ISO_DIR"; exit 1; }
		iso_publish "$ISO_DIR/$OLD_ISO"
		ISO=$OLD_ISO
	fi
	serial_start
	fresh_install
) 2>&1)
echo "$outb" | tail -15
case "$outb" in *"FAIL:"*) fail "box B's install failed"; results ;; *) pass "box B is installed from the same image" ;; esac
check "B runs $FROM too" "$A" "$(rootb)"
note "both boxes get the sync link and the VRRP segment, each on its own VLAN"
nics_for() { # <vmid> <address>: the box off, the two NICs, on again
	(
		VMID=$1
		BOX=$2
		LOG=$WORK/serial-$VMID.log
		FIFO=$WORK/serial-$VMID.fifo
		serial_start
		power_off
		qm set "$VMID" --net1 "virtio,$(lab_bridge $SYNC_NET)" --net2 "virtio,$(lab_bridge $VRRP_NET)" >/dev/null || exit 1
		cold_boot "the pair's NICs"
		wait_ssh 300 && wait_settled 120
	)
}
orig_net1_a=$(qm config "$VMID" | sed -n 's/^net1: //p')
nics_for "$VMID" "$BOX" && pass "A has its NICs for the pair" || fail "A did not come back with its NICs"
nics_for "$VMID_B" "$BOX_B" && pass "B has its NICs for the pair" || fail "B did not come back with its NICs"
check "A sees the sync NIC and the VRRP NIC" 2 "$(box 'ls /sys/class/net | grep -c "^eth[12]$"')"
check "B sees them too" 2 "$(boxb 'ls /sys/class/net | grep -c "^eth[12]$"')"
for b in box boxb; do
	$b "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "$b: lab key trusted" || fail "$b: trust-key"
done
# Each box takes the runner as its time source: the precheck wants the clocks within their limit, and the
# lab's boxes drifted 5 s apart across reboots with none.
for b in box boxb; do
	$b 'flint add /system/ntp/client/server address='"$HOST4"' minpoll=0 maxpoll=1 >/dev/null; flint commit message=ntp 2>&1 | tail -1' | tail -1
done
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 150 ]; do
	[ "$(box 'flint status /system/clock 2>&1' | grep -c '"synced": *"*true')" -ge 1 ] && [ "$(boxb 'flint status /system/clock 2>&1' | grep -c '"synced": *"*true')" -ge 1 ] && break
	sleep 4
done
check_has "A is synchronised to the runner" "true" "$(box 'flint status /system/clock 2>&1' | grep '"synced"')"
check_has "B is synchronised to the runner" "true" "$(boxb 'flint status /system/clock 2>&1' | grep '"synced"')"

note "the pair: each box's fingerprint pinned on the other, a sync link, one VRRP instance"
# The action prints "this-box: <fingerprint>" as text; a quoted JSON line is read the same.
fp_a=$(box "flint $HA pair 2>&1" | sed -n 's/^ *"\{0,1\}this-box"\{0,1\}: *"\{0,1\}\([0-9a-f][0-9a-f]*\)"\{0,1\}.*/\1/p' | head -1)
fp_b=$(boxb "flint $HA pair 2>&1" | sed -n 's/^ *"\{0,1\}this-box"\{0,1\}: *"\{0,1\}\([0-9a-f][0-9a-f]*\)"\{0,1\}.*/\1/p' | head -1)
[ -n "$fp_a" ] && [ -n "$fp_b" ] && pass "both boxes answered pair" || { fail "pair gave no fingerprint (A '$fp_a', B '$fp_b')"; results; }
# The sync link is $SYNC_IF (eth1, a segment the two boxes share) and the VRRP instance is on another
# interface, $VRRP_IF (eth2, a second shared segment): an instance can't be on the sync interface, and
# both need a row (/interface/ethernet) and an address of their own. The VRRP interface is in a zone of
# its own, PAIR: the adverts' firewall rows are a zone's, and with it in no zone the first run on an
# image with keepalived had both boxes active (W-HA-43). The sync interface is in the built-in ha-sync.
VRRP_IF=${VRRP_IF:-eth2}
setup_ha() { # <box function> <role> <local> <peer> <fingerprint of the other> <priority> <VRRP address of this box>
	# The sync address and its interface row, with the pair's settings in the same commit on IPv4. On IPv6 the address
	# is made first and given its time for duplicate address detection: the pair's conntrackd binds it as it starts,
	# and a tentative address is "Address not available" (a commit of both at once was reverted on it, HA-SYNC6-1).
	# An IPv6 sync address goes on /ipv6/address on a box of schema version 7 or later, on /ip/address before it (A-5212):
	# a box of either kind may be set up here.
	_ap=/ip/address
	if [ "${SYNC_FAMILY:-4}" = 6 ] && [ "$($1 'flint get /ipv6/address >/dev/null 2>&1 && echo split' | tr -d '\r' | tail -n 1)" = split ]; then
		_ap=/ipv6/address
	fi
	_syncl=$(printf '/interface/ethernet add default-name=%s\n%s add interface=%s address=%s/%s\n' "$SYNC_IF" "$_ap" "$SYNC_IF" "$3" "$SYNC_PLEN")
	if [ "${SYNC_FAMILY:-4}" = 6 ]; then
		printf '%s\n/commit message="sync address" acknowledge=W-FW-01\n' "$_syncl" | $1 'flint 2>&1; echo pre-rc=$?' | tail -n 2
		sleep 10
		_syncl=
	fi
	printf '%s\n/interface/ethernet add default-name=%s\n/ip/address add interface=%s address=%s/24\n/firewall/zone add name=PAIR interfaces=%s\n%s set disabled=no config-role=%s peer-certificate="%s"\n%s/sync set interface=%s local-address=%s peer-address=%s\n%s/vrrp add name=mgmt interface=%s virtual-router-id=7 virtual-address=198.51.100.7/24 priority=%s advert-interval=200ms\n/commit message="pair" acknowledge=W-HA-1,W-HA-22,W-FW-01\n' \
		"$_syncl" "$VRRP_IF" "$VRRP_IF" "$7" "$VRRP_IF" "$HA" "$2" "$5" "$HA" "$SYNC_IF" "$3" "$4" "$HA" "$VRRP_IF" "$6" | $1 'flint 2>&1; echo rc=$?\'
}
out=$(setup_ha box primary "$SYNC_A" "$SYNC_B" "$fp_b" 150 198.51.100.2)
check_has "A is configured" "rc=0" "$out"
out=$(setup_ha boxb secondary "$SYNC_B" "$SYNC_A" "$fp_a" 90 198.51.100.3)
check_has "B is configured" "rc=0" "$out"
pair_role() { $1 "flint status $HA/status 2>&1" | sed -n 's/^ *"role": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 90 ]; do
	[ "$(pair_role box)" = active ] && [ "$(pair_role boxb)" = standby ] && break
	sleep 3
done
check "A is active" active "$(pair_role box)"
check "B is the standby" standby "$(pair_role boxb)"

if [ "${PAIR_ONLY:-}" = mixed ]; then
need_checks 8
note "T-HA-8 on two real images: A on the current schema, B on an older one (sync link on IPv${SYNC_FAMILY:-4})"
blockedon() { $1 "flint status $HA/status 2>&1" | sed -n 's/^ *"sync-blocked": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
schemaof() { $1 "flint status $HA/status 2>&1" | sed -n 's/^ *"schema-version": "\(.*\)",* *$/\1/p' | head -1 | tr -d '\r'; }
# Counted on the box, so a failed ssh call prints nothing and is no "0".
zoneon() { $1 'flint get /firewall/zone 2>&1 | grep -c SCHEMAMIX'; }
sa=$(schemaof box)
sb=$(schemaof boxb)
note "the schemas: A reads '$sa', B reads '$sb'"
[ -n "$sa" ] && [ -n "$sb" ] && [ "$sa" -gt "$sb" ] && pass "A's schema ($sa) is newer than B's ($sb)" || fail "the boxes do not read different schemas: A '$sa', B '$sb'"
out=$(printf '/firewall/zone add name=SCHEMAMIX interfaces=zmix\n/commit message="a tree of the newer schema"\n' | session)
check_has "A commits a tree of its schema" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 90 ]; do
	case $(blockedon boxb) in *E-HA-52*) break ;; esac
	sleep 3
done
check_has "B refuses the newer tree, saying E-HA-52" "E-HA-52" "$(blockedon boxb)"
note "B's words: $(blockedon boxb | cut -c1-200)"
check "B did not apply it" 0 "$(zoneon boxb)"
check "control: A has the zone" 1 "$(zoneon box)"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 90 ]; do
	case $(blockedon box) in *E-HA-52*) break ;; esac
	sleep 3
done
check_has "A reads B's refusal as E-HA-52" "E-HA-52" "$(blockedon box)"
note "A's words: $(blockedon box | cut -c1-200)"
out=$(boxb "flint $HA resync-config 2>&1; echo rc=\$?")
check_hasnt "resync-config on B is refused while the primary's schema is newer" "rc=0" "$out"
check_has "resync-config says E-HA-52" "E-HA-52" "$out"
check "resync-config applied nothing on B" 0 "$(zoneon boxb)"
note "B is updated to this build's release (schema $sa), by file"
boxb "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "B: lab key trusted" || fail "B: trust-key"
boxb "mkdir -p /var/lib/flintwall/staging; cat >/var/lib/flintwall/staging/$FILE" <"$REL/$FILE"
out=$(boxb "flint /system/update install file=$FILE ack=no-watchdog,pair 2>&1; echo rc=\$?")
check_has "B: the install is accepted" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 900 ]; do
	sleep 10
	[ "$(rootb 2>/dev/null)" = "zroot/ROOT/fw-$GOOD" ] && break
done
check "B runs $GOOD" "zroot/ROOT/fw-$GOOD" "$(rootb 2>/dev/null)"
wait_sync_mixed() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		[ "$(zoneon boxb 2>/dev/null)" = 1 ] && return 0
		sleep 5
	done
	return 1
}
wait_sync_mixed 120 || {
	note "B has not taken the tree by itself: resync-config on B (E-HA-52's remedy)"
	out=$(boxb "flint $HA resync-config 2>&1; echo rc=\$?")
	check_has "resync-config on the updated B is accepted" "rc=0" "$out"
	wait_sync_mixed 120
}
if [ "$(zoneon boxb)" != 1 ]; then
	for b in box boxb; do
		note "$b: the pair's state"
		$b "flint status $HA/status 2>&1" | grep -E 'role|sync|epoch|lag|schema|blocked|diverged|connected|peer' | head -20
		$b "nft list tables; nft list chain inet flintwall input 2>&1 | head -40; flint get /system/health 2>&1 | grep -a '\"id\"'; grep -a -i 'apply\|error\|revert\|failsafe' /var/log/flintwalld.log | grep -v 'takeover gate' | tail -n 25 | cut -c1-300" 2>&1
		$b "ip -6 addr show dev $SYNC_IF; ip -4 addr show dev $SYNC_IF | grep inet; grep -a 'ha:\|replica\|sync' /var/log/flintwalld.log | tail -n 15 | cut -c1-240"
	done
fi
check "B has the tree now that it reads schema $sa" 1 "$(zoneon boxb)"
check "B's block is gone" "" "$(blockedon boxb)"
check "B reads schema $sa" "$sa" "$(schemaof boxb)"
results
fi

note "the update source: a mirror on the runner, soak-time 60 s"
cp "$REL/$FILE" "$REL/index/$FILE" 2>/dev/null
pid=$(serve_dir "$REL/index" "$PORT" 4)
pidbad=$(serve_dir "$REL/index-bad" "$PORTBAD" 4)
sleep 1
use_source() {
	printf '/system/update set source=http://%s:%s channel=testing confirm=auto reboot-delay=0s keep-versions=10\n%s set soak-time=60\n/commit message="pair source" acknowledge=W-UPDATE-HTTP\n' "$HOST4" "$1" "$HA" | session | grep -q 'rc=0'
}
use_source "$PORT" && pass "source set on A" || fail "source not set"
# Replication sends the tree within seconds; wait up to a minute for it on B.
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 60 ]; do
	boxb 'flint get /system/update 2>&1' | grep -q "$HOST4:$PORT" && break
	sleep 3
done
check_has "B has the source too (shared config)" "$HOST4:$PORT" "$(boxb 'flint get /system/update 2>&1')"
cli /system/update check >/dev/null
sleep 5
check_has "A is offered $GOOD" "$GOOD" "$(status)"
ustate() { box "flint status $HA/status 2>&1" | sed -n 's/^ *"update-state": "\(.*\)",* *$/\1/p' | head -1; }
frozen() { # <box function>
	$1 "flint status $HA/status 2>&1 | grep -a '\"update-state\"' | grep -c 'commits frozen'"
}
# A box that installed the release is on trial until its health check keeps it (confirm=auto); one whose
# install update-pair started goes on preparing, arming and rebooting after an abort (the step finishes),
# and an activation waits for all of that: the sixth run's activation during B's trial did nothing, and every later
# round started from B on the new release.
update_state() { $1 "flint status /system/update 2>&1" | sed -n 's/^ *"state": "\(.*\)",* *$/\1/p' | head -1; }
wait_trial_over() { # <box function>
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 600 ]; do
		case $(update_state "$1") in on-trial | armed | rebooting | preparing | prepared | "") sleep 10 ;; *) return 0 ;; esac
	done
	return 1
}
back_to_from() { # B only: activate $FROM on B and wait
	wait_trial_over boxb || fail "B's trial of the new release did not end in 600 s: $(update_state boxb)"
	_out=$(boxb "flint /system/update/boot-environment activate fw-$FROM trial=no ack=auth 2>&1; echo rc=\$?")
	check_has "B: activating $FROM is accepted" "rc=0" "$_out"
	# An activation sets the next boot and reboots nothing (test 42): reboot B into it.
	boxb "flint /system/reboot reboot" >/dev/null 2>&1
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 400 ]; do
		sleep 10
		[ "$(rootb 2>/dev/null)" = "$A" ] && break
	done
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 120 ]; do
		[ "$(pair_role boxb)" = standby ] && break
		sleep 3
	done
}

# update-pair's precheck wants the config in sync: after a commit, wait for B to have it.
# And A the active, B the standby: after a failed soak A takes the role back a moment after the
# update ends (the tenth run started the next round too soon: "run update-pair on the active box").
wait_sync() {
	# B's own update settled too: the precheck wants the peer idle ("the peer's update is rebooting").
	wait_trial_over boxb || return 1
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 180 ]; do
		box "flint status $HA/status 2>&1" | grep -q '"config-in-sync": "true"' &&
			[ "$(pair_role box)" = active ] && [ "$(pair_role boxb)" = standby ] && return 0
		sleep 3
	done
	return 1
}

# PAIR_ONLY=revert runs the pair's setup and the revert section alone (a rerun after a fix to it).
if [ "${PAIR_ONLY:-}" != revert ]; then
note "UPD-PAIR-ACK-1: without the acknowledgement the precheck says which one, and nothing is frozen"
wait_sync && pass "config in sync first" || fail "config not in sync after 120 s"
out=$(cli $HA update-pair)
check_has "update-pair is accepted as an action" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 120 ]; do
	case $(ustate) in *"not running"*) break ;; esac
	sleep 2
done
check_has "it stopped at its precheck, naming the acknowledgement" "ack=no-watchdog" "$(ustate)"
check "nothing is frozen on A" 0 "$(frozen box)"
check "nor on B" 0 "$(frozen boxb)"
check "B was sent nothing (still on $FROM)" "$A" "$(rootb)"

note "an abort at each step"
for step in update-peer peer-ready soak; do
	note "abort at $step"
	wait_sync && pass "$step: config in sync first" || fail "$step: config not in sync after 120 s: $(box "flint status $HA/status 2>&1" | grep sync-blocked)"
	out=$(cli $HA update-pair ack=no-watchdog)
	check_has "$step: update-pair is accepted" "rc=0" "$out"
	_t=$(date +%s)
	hit=
	while [ $(($(date +%s) - _t)) -lt 600 ]; do
		case $(ustate) in *"at $step"*) hit=1; break ;; *"not running"*) break ;; esac
		sleep 1
	done
	[ -n "$hit" ] && pass "$step: reached" || { fail "$step: never reached: $(ustate)"; cli $HA abort-update >/dev/null; continue; }
	check "$step: while it runs, commits are frozen on A" 1 "$(frozen box)"
	out=$(printf '/system/identity set name=frozen-%s\n/commit message="in the freeze"\n' "$step" | session)
	# The CLI shows an error's text without its E- code (the code is in --json).
	check_has "$step: a commit in the freeze is refused" "has frozen commits on this pair" "$out"
	cli $HA abort-update >/dev/null
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt 600 ]; do
		case $(ustate) in *"not running"*) break ;; esac
		sleep 3
	done
	check_has "$step: it stopped" "not running" "$(ustate)"
	check "$step: the freeze is lifted on A" 0 "$(frozen box)"
	check "$step: A was not updated (it goes last)" "$A" "$(root_now)"
	# An abort after the failover leaves A held out of the active role (the failover's hold), and
	# nothing lifts it (UPD-PAIR-ABORT-1): lift it, as an operator would, so A takes the role back.
	if box "flint status $HA/status 2>&1" | grep -q '"failover-held": "true'; then
		note "$step: A is held out of the active role after the abort: clear-failover"
		cli $HA clear-failover >/dev/null
	fi
	# Each control zone names an interface of its own: one name in two zones is E-FW-01, and a name
	# need not exist (the gate's run had lan0 in every one).
	out=$(printf '/firewall/zone add name=A-%s interfaces=za%s\n/commit message="after the abort"\n' "$step" "$step" | session)
	check_has "$step: control: a commit after the abort goes through" "rc=0" "$out"
	# B may be rebooting into the release, or on its trial: wait until it answers and its update has
	# settled (the seventh run read an empty root while B rebooted).
	wait_trial_over boxb || fail "$step: B's update did not settle in 600 s: $(update_state boxb)"
	# Read once B answers: while it reboots into the release the read is empty, which is no 0 (the first run of the
	# confirmation round read it then and failed twice, on a reboot the abort had come too late to stop).
	check "$step: and on B" 0 "$(frozen boxb)"
	case $(rootb) in
	"$A") note "$step: B is still on $FROM" ;;
	"$B" | "$B"-*) note "$step: B finished its install before the abort took effect: back to $FROM"; back_to_from ;;
	*) fail "$step: B's root is $(rootb)" ;;
	esac
	check "$step: B is on $FROM for the next round" "$A" "$(rootb)"
done

note "the whole procedure"
wait_sync && pass "config in sync first" || fail "config not in sync after 120 s"
out=$(cli $HA update-pair ack=no-watchdog)
check_has "update-pair is accepted" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 2400 ]; do
	sleep 15
	box true 2>/dev/null || continue
	case $(ustate) in *"not running"*) break ;; esac
done
wait_ssh 600
wait_settled 120
check_has "the update ended" "not running" "$(ustate)"
check "A runs $GOOD" "$B" "$(root_now | sed "s|-[0-9]*$||")"
check "B runs $GOOD" "$B" "$(rootb | sed "s|-[0-9]*$||")"
check "the freeze is lifted on both" 0 "$(($(frozen box) + $(frozen boxb)))"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 180 ]; do
	r=$(pair_role box)$(pair_role boxb)
	case $r in activestandby | standbyactive) break ;; esac
	sleep 5
done
check_has "one active and one standby again" "active" "$(pair_role box)$(pair_role boxb)"
check_has "and the other standby" "standby" "$(pair_role box)$(pair_role boxb)"
# The trial is kept after five passing rounds of its checks, about ten seconds after the boot: a commit before
# that is warned of the trial (W-UPDATE-TRIAL), so wait for the update's own state to leave it (up to 120 s).
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 120 ]; do
	case $(state) in on-trial* | armed* | rebooting* | unconfirmed*) sleep 3 ;; *) break ;; esac
done
out=$(printf '/firewall/zone add name=ENDED interfaces=zended\n/commit message="after the update"\n' | session)
check_has "a commit after the update goes through" "rc=0" "$out"
fi

note "the revert of the second box: an index that offers a release whose kernel panics"
# Both boxes back to $FROM first, each by activation and a reboot (A is the active one: it fails over
# by itself as it goes down).
root_of() { $1 "awk '\$2 == \"/\" { print \$1 }' /proc/mounts"; }
for f in box boxb; do
	wait_trial_over $f || fail "$f: the trial of the new release did not end in 600 s"
	if [ "$(root_of $f)" = "$A" ]; then
		note "$f already runs $FROM"
		continue
	fi
	out=$($f "flint /system/update/boot-environment activate fw-$FROM trial=no ack=auth 2>&1; echo rc=\$?")
	check_has "$f: activating $FROM is accepted" "rc=0" "$out"
	# It sets the next boot and reboots nothing (test 42): reboot into it.
	$f "flint /system/reboot reboot" >/dev/null 2>&1
done
sleep 60
wait_ssh 600
wait_settled 120
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 400 ]; do
	[ "$(rootb 2>/dev/null)" = "$A" ] && [ "$(root_now)" = "$A" ] && break
	sleep 10
done
check "A is on $FROM again" "$A" "$(root_now)"
check "B is on $FROM again" "$A" "$(rootb)"
if [ -z "${NO_SOAK_ROUND:-}" ]; then
note "a failed soak: the updated peer, active, gives the role up before its revert, and this box holds it"
# The soak fails when a check on the updated box reads down while it is the active. A probe in no track-check
# fails nothing else (the box keeps the role: with it in a track-check the box would fault by itself and this
# would not be the path under test). The runner drops B's echo requests once the soak has begun, so only B's probe
# goes down. IPv4 only: the probe and the drop are IPv4.
# A box keeps the highest index version it has seen (A-1351) and the broken release's index is above this one,
# so this round runs before the box is pointed at that index: the source is still the good release's.
cli /system/update check >/dev/null
sleep 5
check_has "A is offered $GOOD" "$GOOD" "$(status)"
out=$(printf '/routing/check add name=probe47 type=icmp target=%s interval=1s fail-threshold=2 recover-threshold=1 initial-state=up
/commit message="a probe for the soak"
' "$HOST4" | session)
check_has "a probe check that no track-check names is committed" "rc=0" "$out"
wait_sync && pass "config in sync, A active, B standby, before the failed soak" || fail "config not in sync before the failed soak"
nft delete table inet fw47 2>/dev/null
out=$(cli $HA update-pair ack=no-watchdog)
check_has "the soak round: update-pair is accepted" "rc=0" "$out"
_t=$(date +%s)
dropped=
bactive=
nf0=$(boxb "grep -a -c 'ha: failover' /var/log/flintwalld.log 2>/dev/null")
nr0=$(boxb "grep -a -c 'active -> fault' /var/log/flintwalld.log 2>/dev/null")
while [ $(($(date +%s) - _t)) -lt 1800 ]; do
	st=$(ustate)
	case $st in *"not running"*) break ;; esac
	[ "$(pair_role boxb)" = active ] && bactive=1
	# Only once B is the active and this box has had a moment to see it healthy: dropped at once, B would
	# never read healthy and the soak would wait out its whole readiness time before it failed.
	case $st in *"at soak"*)
		if [ -z "$dropped" ] && [ -n "$bactive" ]; then
			sleep 8
			nft add table inet fw47 && nft add chain inet fw47 in '{ type filter hook input priority -10; }' &&
				nft add rule inet fw47 in ip saddr "$BOX_B" icmp type echo-request drop && dropped=1
			note "the runner drops B's probe: $dropped"
		fi
		;;
	esac
	sleep 1
done
nft delete table inet fw47 2>/dev/null
check "the runner's drop of B's probe was installed" 1 "$dropped"
check "B was the active before it gave the role up" 1 "$bactive"
wait_ssh 400
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 600 ]; do
	[ "$(rootb 2>/dev/null)" = "$A" ] && break
	sleep 10
done
check "the failed soak's revert: B is on $FROM again" "$A" "$(rootb)"
# B's own log is the record of the give-up: its planned failover and its role leaving active (to fault, held
# by it), both before the reboot of its revert, and it outlives the reboot. Sampling the role from outside
# missed the few seconds in between.
nf1=$(boxb "grep -a -c 'ha: failover' /var/log/flintwalld.log 2>/dev/null")
nr1=$(boxb "grep -a -c 'active -> fault' /var/log/flintwalld.log 2>/dev/null")
check "B asked for its own planned failover (a new failover line in its log)" 1 "$([ "${nf1:-0}" -gt "${nf0:-0}" ] && echo 1)"
check "and its role left active, to fault, held by it" 1 "$([ "${nr1:-0}" -gt "${nr0:-0}" ] && echo 1)"
check "A was not updated" "$A" "$(root_now)"
check_has "the result says the soak failed and the peer rolled back" "peer rolled back" "$(ustate)"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 180 ]; do
	[ "$(pair_role box)" = active ] && [ "$(pair_role boxb)" = standby ] && break
	sleep 3
done
check "after the revert this box is active" active "$(pair_role box)"
check "and B is the standby" standby "$(pair_role boxb)"
check "the freeze is lifted on both after the failed soak" 0 "$(($(frozen box) + $(frozen boxb)))"
out=$(printf '/routing/check remove probe47
/commit message="no probe"
' | session)
check_has "the probe check is removed again" "rc=0" "$out"
wait_sync || note "config not back in sync after the probe's removal"

use_source "$PORTBAD" && pass "source set to the broken release's index" || fail "source not set"
cli /system/update check >/dev/null
sleep 5
wait_sync || fail "config not in sync after 120 s, before the revert"
cli $HA update-pair ack=no-watchdog >/dev/null
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 1800 ]; do
	sleep 15
	box true 2>/dev/null || continue
	case $(ustate) in *"not running"*) break ;; esac
done
wait_ssh 400
check "A was not touched: still on $FROM" "$A" "$(root_now)"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 600 ]; do
	[ "$(rootb 2>/dev/null)" = "$A" ] && break
	sleep 10
done
check "B reverted to $FROM by itself" "$A" "$(rootb)"
check_has "the update says why it stopped" "revert" "$(ustate)"
check_has "an alarm says the pair is on mixed versions or the update failed" "ha" "$(alarms)"
check "the freeze is lifted on both" 0 "$(($(frozen box) + $(frozen boxb)))"

fi

if [ "${PAIR_ONLY:-}" != revert ]; then
note "T-HA-8 on real boxes: B on the older version, A on the newer"
# A runs $FROM here, so make A the newer: activate $GOOD on A alone, then commit something on it.
out=$(box "flint /system/update/boot-environment activate fw-$GOOD trial=no 2>&1; echo rc=\$?")
check_has "A: activating $GOOD is accepted" "rc=0" "$out"
box "flint /system/reboot reboot" >/dev/null 2>&1
sleep 60
wait_ssh 600
wait_settled 120
check "A runs $GOOD" "$B" "$(root_now | sed "s|-[0-9]*$||")"
out=$(printf '/firewall/zone add name=NEWER interfaces=znewer\n/commit message="a tree of the newer schema"\n' | session)
check_has "A commits" "rc=0" "$out"
sleep 10
if [ "$(rootb)" = "$A" ]; then
	note "this build has one schema for both versions, so E-HA-52 cannot show on real boxes: the namespace test with the schematest build is what shows it"
fi
# Replication sends the tree within seconds; wait up to 90 s for it on B, and say what B's pair looks like if it does not come.
# A box that activates a version goes back to the config that version last had, so A's revision can be below the
# one the pair has reached meanwhile (the commits of the rounds since, B has them), and B refuses a tree older
# than its own ("revision 9 is older than the 11 this box has"). More commits on A bring it above, as an
# operator's next changes would.
_t=$(date +%s)
_i=0
while [ $(($(date +%s) - _t)) -lt 150 ]; do
	boxb 'flint get /firewall/zone 2>&1' | grep -q NEWER && break
	_i=$((_i + 1))
	printf '/firewall/zone add name=NEWER%s interfaces=znewer%s
/commit message="another change on the newer box"
' "$_i" "$_i" | session >/dev/null
	sleep 6
done
note "A made $_i more commits before B took the tree"
boxb 'flint get /firewall/zone 2>&1' | grep -q NEWER || { note "B did not take the tree; B's pair status, then A's:"; boxb "flint status $HA/status 2>&1" | grep -E 'role|sync|epoch|lag|schema|blocked' | head -12; box "flint status $HA/status 2>&1" | grep -E 'role|sync|epoch|lag|schema|blocked|held' | head -14; for b in box boxb; do note "$b: the pair's log"; $b "grep -a 'ha:\|replica\|sync' /var/log/flintwalld.log | tail -25 | cut -c1-220"; done; }
check_has "B takes the tree when the schemas are the same" "NEWER" "$(boxb 'flint get /firewall/zone 2>&1')"
fi

results

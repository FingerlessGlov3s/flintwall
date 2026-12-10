#!/bin/sh
# Route health checks with several targets and a quorum (T-CHECK-LAB; A-5170 to A-5175). Two WANs, each default
# with a check of its own family on the same three targets, both families:
#   WAN1   eth0 (vmbr90),  gateway 10.90.0.1 / 2001:db8:90::1, distance 1
#   WAN2   eth1 (vmbr902), gateway 10.92.0.1 / 2001:db8:92::1, distance 2
# The targets, 198.51.100.1-3 and 2001:db8:fe::1-3, are on the runner's loopback, and both WANs' checks probe all
# three with down-when=2. The runner fails a target for WAN1 alone by dropping its replies to WAN1's address (a
# blackhole rule from the target to the box's eth0 address), so WAN2's probes of the same target still pass. Then:
#   one of three   WAN1's check stays up and traffic stays on WAN1 (the control for the quorum)
#   two of three   WAN1's check goes down, the default moves to WAN2, WAN2's check of the same targets stays up;
#                  the check's status has a row per target and the quorum line, and the route says why
#   recovery       one target back is two passing, the check is up, traffic is back on WAN1
#   probes         each check's probes leave by its own port, from its own address, to every target
#   own traffic    with a host route for target 3 through WAN2, the box's own ping to it leaves by eth1 while
#                  WAN1's probes of it leave by eth0; the positive control is the rule F7 found, one that takes
#                  every packet to the target into WAN1's private table, which sends the same ping out of eth0
# Every expected value is written here from the decisions, not read from the box.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
[ -z "${REAL_BOX:-}" ] || {
	echo "this test is for the lab's VM, not a real box"
	exit 2
}
serial_start
BOX6=${BOX6:-2001:db8:90::11}
GW6=${GW6:-2001:db8:90::1}
BOX4=10.90.0.11
W2_4=10.92.0.11
W2_6=2001:db8:92::11
need_checks 60

# The runner's side: WAN2's gateway on vmbr902, the three targets and a data target on its loopback.
lab_up() {
	ip addr replace 10.92.0.1/24 dev vmbr902
	ip -6 addr replace 2001:db8:92::1/64 dev vmbr902 nodad
	for a in 1 2 3 7; do
		ip addr replace "198.51.100.$a/32" dev lo
		ip -6 addr replace "2001:db8:fe::$a/128" dev lo nodad
	done
}
# fail_wan1 <n>: the runner drops its replies from target n to WAN1's address, on both families
fail_wan1() {
	ip rule add pref 90 from "198.51.100.$1" to "$BOX4" blackhole
	ip -6 rule add pref 90 from "2001:db8:fe::$1" to "$BOX6" blackhole
}
heal_wan1() {
	ip rule del pref 90 from "198.51.100.$1" to "$BOX4" blackhole 2>/dev/null
	ip -6 rule del pref 90 from "2001:db8:fe::$1" to "$BOX6" blackhole 2>/dev/null
}
lab_down() {
	for a in 1 2 3; do heal_wan1 "$a"; done
	ip addr del 10.92.0.1/24 dev vmbr902 2>/dev/null
	ip -6 addr del 2001:db8:92::1/64 dev vmbr902 2>/dev/null
	for a in 1 2 3 7; do
		ip addr del "198.51.100.$a/32" dev lo 2>/dev/null
		ip -6 addr del "2001:db8:fe::$a/128" dev lo 2>/dev/null
	done
}
trap 'lab_down' EXIT
trap 'exit 1' INT TERM HUP

note "a fresh install, static management on IPv4 and IPv6, each with a gateway"
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" "mgmt-gateway6=$GW6" || results
wait_settled 120
lab_up

session() { box 'flint 2>&1; echo rc=$?'; }
kernel() { box "ip $1 route show default table main" | tr -d '\r'; }
via() { box "ip $1 route get $2" | tr -d '\r' | grep -a -o 'dev [a-z0-9]*' | head -1; }
# acks <dry run's text>: the W- codes it asks to acknowledge, comma-joined
acks() { printf '%s\n' "$1" | grep -a -o 'W-[A-Z0-9]*-[0-9A-Z]*' | sort -u | tr '\n' ',' | sed 's/,$//'; }
# targets <check>: one line per target, "<target> <state> <consecutive-failures>", from the check's status
targets() {
	box "flint status /routing/check $1 2>&1" | python3 -c '
import json, sys
def walk(v):
    if isinstance(v, dict):
        t = v.get("targets")
        if isinstance(t, list) and t and isinstance(t[0], dict):
            for r in t:
                print(r.get("target"), r.get("state"), r.get("consecutive-failures"))
            return True
        return any(walk(x) for x in v.values())
    if isinstance(v, list):
        return any(walk(x) for x in v)
    return False
try:
    walk(json.load(sys.stdin))
except Exception as e:
    print("unreadable", e)
'
}
# field <check> <field>: one status field of a check, from the same JSON
field() {
	box "flint status /routing/check $1 2>&1" | python3 -c '
import json, sys
f = sys.argv[1]
def walk(v):
    if isinstance(v, dict):
        if f in v and not isinstance(v[f], (dict, list)):
            print(v[f]); return True
        return any(walk(x) for x in v.values())
    if isinstance(v, list):
        return any(walk(x) for x in v)
    return False
try:
    walk(json.load(sys.stdin))
except Exception as e:
    print("unreadable", e)
' "$2" | head -1
}
# wait_via <seconds> <dev v4> <dev v6>: until the data target leaves by those ports on both families
wait_via() {
	_t=$(date +%s)
	while [ $(($(date +%s) - _t)) -lt "$1" ]; do
		[ "$(via -4 198.51.100.7)" = "dev $2" ] && [ "$(via -6 2001:db8:fe::7)" = "dev $3" ] && break
		sleep 1
	done
	note "after $(($(date +%s) - _t)) s"
}

note "two WANs, each default with a check on the same three targets, down-when=2"
T4=198.51.100.1,198.51.100.2,198.51.100.3
T6=2001:db8:fe::1,2001:db8:fe::2,2001:db8:fe::3
CFG='/interface/ethernet add default-name=eth1
/firewall/zone add name=wan2 interfaces=eth1
/ip/address add address='"$W2_4"'/24 interface=eth1
/ipv6/address add address='"$W2_6"'/64 interface=eth1 no-dad=yes
/routing/check add name=wan1-4 type=icmp target='"$T4"' down-when=2 gateway=10.90.0.1 interval=1s fail-threshold=2 recover-threshold=1
/routing/check add name=wan1-6 type=icmp target='"$T6"' down-when=2 gateway='"$GW6"' interval=1s fail-threshold=2 recover-threshold=1
/routing/check add name=wan2-4 type=icmp target='"$T4"' down-when=2 gateway=10.92.0.1 interval=1s fail-threshold=2 recover-threshold=1
/routing/check add name=wan2-6 type=icmp target='"$T6"' down-when=2 gateway=2001:db8:92::1 interval=1s fail-threshold=2 recover-threshold=1
/ip/route set where dst-address=0.0.0.0/0 check=wan1-4
/ipv6/route set where dst-address=::/0 check=wan1-6
/ip/route add dst-address=0.0.0.0/0 gateway=10.92.0.1 distance=2 check=wan2-4 comment=wan2-4
/ipv6/route add dst-address=::/0 gateway=2001:db8:92::1 distance=2 check=wan2-6 comment=wan2-6'
dry=$(printf '%s\n/commit check\n/discard\n' "$CFG" | session)
echo "$dry" | grep -a 'E-\|W-' | head -6 | cut -c1-240 | sed 's/^/    /'
check_hasnt "two checks sharing targets with down-when=2 don't warn of it" "W-CHECK-SHARED" "$dry"
# The near miss: the same with down-when=1, which one target's failure moves, warns.
dry1=$(printf '%s\n/commit check\n/discard\n' "$(printf '%s\n' "$CFG" | sed 's/down-when=2/down-when=1/')" | session)
check_has "the control: the same checks with down-when=1 warn" "W-CHECK-SHARED" "$dry1"
# A quorum that cannot be met is refused.
bad=$(printf '/routing/check add name=bad type=icmp target=%s down-when=4\n/commit check\n/discard\n' "$T4" | session)
check_has "down-when=4 of three targets is refused" "E-CHECK-QUORUM" "$bad"
ACK=$(acks "$dry")
note "acknowledged: ${ACK:-none}"
if [ -n "$ACK" ]; then A="acknowledge=$ACK"; else A=; fi
out=$(printf '%s\n/commit confirm=5m message="two WANs, checks of three targets" %s\n/confirm\n' "$CFG" "$A" | session)
echo "$out" | tail -4 | cut -c1-240 | sed 's/^/    /'
check_has "two WANs committed" "rc=0" "$out"
check_hasnt "and nothing refused" "E-" "$(echo "$out" | grep -a 'E-[A-Z]*-')"
sleep 8
check "the list reads back as three targets" "$T4" "$(box 'flint /routing/check get wan1-4 target 2>&1' | tr -d '\r' | head -1)"
for c in wan1-4 wan1-6 wan2-4 wan2-6; do
	check "$c is up" up "$(field "$c" state)"
done
check "IPv4: data leaves by WAN1" "dev eth0" "$(via -4 198.51.100.7)"
check "IPv6: data leaves by WAN1" "dev eth0" "$(via -6 2001:db8:fe::7)"
check "IPv4: WAN1's check has a row per target, all up" "198.51.100.1 up 0|198.51.100.2 up 0|198.51.100.3 up 0" "$(targets wan1-4 | tr '\n' '|' | sed 's/|$//')"
check "IPv6: WAN1's check has a row per target, all up" "2001:db8:fe::1 up 0|2001:db8:fe::2 up 0|2001:db8:fe::3 up 0" "$(targets wan1-6 | tr '\n' '|' | sed 's/|$//')"

note "probes: each check's leave by its own port, from its own address, to every target"
for fam in 4 6; do
	if [ $fam = 4 ]; then f=icmp a1=$BOX4 a2=$W2_4 t=198.51.100.; else f=icmp6 a1=$BOX6 a2=$W2_6 t=2001:db8:fe::; fi
	timeout 6 tcpdump -n -l -i vmbr90 "$f" >"$WORK/c90.txt" 2>/dev/null &
	c1=$!
	timeout 6 tcpdump -n -l -i vmbr902 "$f" >"$WORK/c902.txt" 2>/dev/null &
	c2=$!
	wait $c1 $c2
	for n in 1 2 3; do
		check "IPv$fam: WAN1's probes of target $n leave by eth0 from its address" 1 "$([ "$(grep -a -F "$a1 > $t$n: ICMP" "$WORK/c90.txt" | grep -c 'echo request')" -gt 0 ] && echo 1)"
		check "IPv$fam: WAN2's probes of target $n leave by eth1 from its address" 1 "$([ "$(grep -a -F "$a2 > $t$n: ICMP" "$WORK/c902.txt" | grep -c 'echo request')" -gt 0 ] && echo 1)"
	done
	check "IPv$fam: none of WAN2's probes leave by eth0" 0 "$(grep -a -c "$a2 > " "$WORK/c90.txt")"
	check "IPv$fam: none of WAN1's probes leave by eth1" 0 "$(grep -a -c "$a1 > " "$WORK/c902.txt")"
done

note "one target of three fails for WAN1: the quorum holds it up (the control)"
fail_wan1 1
sleep 10
check "IPv4: WAN1's check of target 1 sees it down" "198.51.100.1 down" "$(targets wan1-4 | head -1 | cut -d' ' -f1,2)"
check "IPv6: WAN1's check of target 1 sees it down" "2001:db8:fe::1 down" "$(targets wan1-6 | head -1 | cut -d' ' -f1,2)"
check "IPv4: WAN1's check is still up on one of three" up "$(field wan1-4 state)"
check "IPv6: WAN1's check is still up on one of three" up "$(field wan1-6 state)"
check_has "IPv4: its quorum line says so" "1 of 3 targets failing" "$(field wan1-4 quorum)"
check "IPv4: data still leaves by WAN1" "dev eth0" "$(via -4 198.51.100.7)"
check "IPv6: data still leaves by WAN1" "dev eth0" "$(via -6 2001:db8:fe::7)"
check "IPv4: WAN2's check of the same target is up" "198.51.100.1 up" "$(targets wan2-4 | head -1 | cut -d' ' -f1,2)"

note "two of three fail for WAN1: it goes down and traffic moves to WAN2"
fail_wan1 2
wait_via 60 eth1 eth1
check "IPv4: data leaves by WAN2" "dev eth1" "$(via -4 198.51.100.7)"
check "IPv6: data leaves by WAN2" "dev eth1" "$(via -6 2001:db8:fe::7)"
check_has "IPv4: and answers" " 0% packet loss" "$(box 'ping -c 2 -W 2 198.51.100.7')"
check_has "IPv6: and answers" " 0% packet loss" "$(box 'ping -6 -c 2 -W 2 2001:db8:fe::7')"
check "IPv4: WAN1's check is down" down "$(field wan1-4 state)"
check "IPv6: WAN1's check is down" down "$(field wan1-6 state)"
check "IPv4: WAN2's check of the same targets is up" up "$(field wan2-4 state)"
check "IPv6: WAN2's check of the same targets is up" up "$(field wan2-6 state)"
check "IPv4: WAN1's rows: two down, one up" "198.51.100.1 down|198.51.100.2 down|198.51.100.3 up" "$(targets wan1-4 | cut -d' ' -f1,2 | tr '\n' '|' | sed 's/|$//')"
check "IPv6: WAN1's rows: two down, one up" "2001:db8:fe::1 down|2001:db8:fe::2 down|2001:db8:fe::3 up" "$(targets wan1-6 | cut -d' ' -f1,2 | tr '\n' '|' | sed 's/|$//')"
Q=$(field wan1-4 quorum)
note "quorum: $Q"
# Every target has a state, so the line gives the failing alone (the passing are the rest).
check "IPv4: the quorum line" "2 of 3 targets failing (down at 2 failing, up at 2 passing)" "$Q"
check_has "IPv6: the quorum line" "2 of 3 targets failing" "$(field wan1-6 quorum)"
LE=$(field wan1-4 last-error)
note "last-error: $LE"
check_has "IPv4: last-error names a failing target" "198.51.100.1" "$LE"
check_hasnt "IPv4: and not the passing one" "198.51.100.3" "$LE"
RS=$(box 'flint /ip/route print status 2>&1')
check_has "the route's status says why" "2 of 3 targets failing" "$RS"
check "IPv4: WAN1's default is out of main" 0 "$(kernel -4 | grep -c 'via 10.90.0.1')"
check "IPv6: WAN1's default is out of main" 0 "$(kernel -6 | grep -c "via $GW6")"
check "IPv4: management on the port's own network still answers" ok "$(box 'echo ok' | tr -d '\r')"

note "recovery: target 2 back is two of three passing"
heal_wan1 2
wait_via 60 eth0 eth0
check "IPv4: data leaves by WAN1 again" "dev eth0" "$(via -4 198.51.100.7)"
check "IPv6: data leaves by WAN1 again" "dev eth0" "$(via -6 2001:db8:fe::7)"
check "IPv4: WAN1's check is up" up "$(field wan1-4 state)"
check "IPv6: WAN1's check is up" up "$(field wan1-6 state)"
check_has "IPv4: the quorum line" "1 of 3 targets failing" "$(field wan1-4 quorum)"
heal_wan1 1
sleep 4

note "own traffic: a host route for target 3 through WAN2; the box's own ping takes it, WAN1's probes don't"
OWN='/ip/route add dst-address=198.51.100.3/32 gateway=10.92.0.1 comment=own4
/ipv6/route add dst-address=2001:db8:fe::3/128 gateway=2001:db8:92::1 comment=own6'
out=$(printf '%s\n/commit message="a host route for target 3"\n' "$OWN" | session)
check_has "the host routes are committed" "rc=0" "$out"
sleep 4
check "IPv4: main sends target 3 by eth1" "dev eth1" "$(via -4 198.51.100.3)"
check "IPv6: main sends target 3 by eth1" "dev eth1" "$(via -6 2001:db8:fe::3)"
# own <fam> <ping size>: captures on both bridges while the box pings target 3 with that size; prints
# "<packets of that size on vmbr90> <on vmbr902> <WAN1's probes of target 3 on vmbr90>"
own() {
	if [ "$1" = 4 ]; then f=icmp t=198.51.100.3 p=ping a1=$BOX4; else f=icmp6 t=2001:db8:fe::3 p="ping -6" a1=$BOX6; fi
	timeout 7 tcpdump -n -l -i vmbr90 "$f and dst $t" >"$WORK/o90.txt" 2>/dev/null &
	c1=$!
	timeout 7 tcpdump -n -l -i vmbr902 "$f and dst $t" >"$WORK/o902.txt" 2>/dev/null &
	c2=$!
	sleep 1.5
	box "$p -c 3 -s $2 -W 2 $t" >/dev/null 2>&1
	wait $c1 $c2
	# the ICMP payload plus its header: 8 bytes on either family
	n=$(($2 + 8))
	echo "$(grep -a -c "request.*length $n\$" "$WORK/o90.txt") $(grep -a -c "request.*length $n\$" "$WORK/o902.txt") $(grep -a -F "$a1 > " "$WORK/o90.txt" | grep -c 'length 64$')"
}
for fam in 4 6; do
	set -- $(own $fam 333)
	check "IPv$fam: the box's own ping to target 3 leaves by eth1, as main says" 3 "$2"
	check "IPv$fam: and none of it by eth0" 0 "$1"
	check "IPv$fam: while WAN1's probes of target 3 leave by eth0" 1 "$([ "$3" -gt 0 ] && echo 1)"
done
# The positive control: a rule that takes every packet the box sends to target 3 into WAN1's private table, as the
# reply rule with no source did (F7), sends the same ping out of eth0. It goes before the checks' own rules (17 on).
for fam in 4 6; do
	if [ $fam = 4 ]; then t=198.51.100.3 a1=$BOX4 ipf=-4; else t=2001:db8:fe::3 a1=$BOX6 ipf=-6; fi
	R=$(box "ip $ipf rule show" | tr -d '\r' | grep -a "from $a1 to $t iif lo lookup" | head -1)
	note "WAN1's reply rule: $R"
	check_has "IPv$fam: WAN1's reply rule is scoped to its own address" "from $a1 to $t iif lo" "$R"
	TBL=$(echo "$R" | sed -n 's/.*lookup \([0-9a-z-]*\).*/\1/p')
	box "ip $ipf rule add pref 10 to $t iif lo lookup $TBL"
	check_has "IPv$fam: the control's rule is in" "from all to $t iif lo lookup $TBL" "$(box "ip $ipf rule show pref 10" | tr -d '\r')"
	set -- $(own $fam 333)
	box "ip $ipf rule del pref 10 to $t iif lo lookup $TBL"
	check "IPv$fam: the control: with the unscoped rule the ping leaves by eth0" 3 "$1"
	check "IPv$fam: the control: and none by eth1" 0 "$2"
done

results

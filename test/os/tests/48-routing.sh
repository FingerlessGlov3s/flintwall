#!/bin/sh
# The routing daemons on a box built from the image (A-1699): BIRD runs from the image when BGP is
# configured, answers on its control socket, holds a BGP session on each family with a peer, and puts
# what it learns in the kernel; with BGP removed it stops and the routes go. keepalived is in the image
# and runs (the pair itself is test 47).
#
# The peer is the runner's own BIRD (Alpine's package, another version than the box's), AS 64500 (a
# documentation ASN: BIRD's guard rejects a path with a private one, A-1699's first run), on
# the management segment: 10.90.0.1 and 2001:db8:90::1, announcing 198.51.100.0/24 and 2001:db8:4800::/48.
# The box is AS 64512 at 10.90.0.11 and 2001:db8:90::11. Everything is read from the box: BIRD's own
# socket, its process and the kernel's routes; the peer's view is the control.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

BOX6=2001:db8:90::11
RUN4=10.90.0.1
RUN6=2001:db8:90::1
PEER=/run/fw-bgp-peer
P4=198.51.100.0/24
P6=2001:db8:4800::/48
pb() { box "$@"; }
fl() { pb "flint $* 2>&1"; }
idof() { tr -d ' ,"' | grep -m1 '^id:' | cut -d: -f2; }
peer_stop() {
	[ -s $PEER/pid ] && kill "$(cat $PEER/pid)" 2>/dev/null
	true
}
trap 'peer_stop; rm -rf $PEER; vm_unlock' EXIT
trap 'exit 1' INT TERM HUP

note "the peer: the runner's BIRD, on both families"
command -v bird >/dev/null || {
	fail "the runner has no bird: run setup-runner.sh (it installs Alpine's)"
	results
}
ip -6 addr replace $RUN6/64 dev vmbr90 nodad
peer_stop
rm -rf $PEER && mkdir -p $PEER
cat >$PEER/bird.conf <<EOF
router id $RUN4;
protocol device {}
protocol static s4 { ipv4; route $P4 blackhole; }
protocol static s6 { ipv6; route $P6 blackhole; }
protocol bgp b4 { local $RUN4 as 64500; neighbor 10.90.0.11 as 64512; ipv4 { import none; export all; }; }
protocol bgp b6 { local $RUN6 as 64500; neighbor $BOX6 as 64512; ipv6 { import none; export all; }; }
EOF
bird -c $PEER/bird.conf -s $PEER/ctl -P $PEER/pid
sleep 1
check "the peer is running" 1 "$([ -s $PEER/pid ] && kill -0 "$(cat $PEER/pid)" 2>/dev/null && echo 1)"
pctl() { birdc -s $PEER/ctl "$@" 2>&1; }

note "the box, with an IPv4 and an IPv6 management address"
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=routing install_and_boot "mgmt-ipv6=$BOX6/64" || results
check_has "the box answers on IPv6 too" "$BOX6" "$(pb 'ip -6 addr show')"
check "BIRD is in the image" "BIRD version 3.4.0" "$(pb '/usr/sbin/bird --version 2>&1')"
check_has "keepalived is in the image, and runs" "Keepalived v2.4.3" "$(pb '/usr/sbin/keepalived --version 2>&1 | head -1')"
check "control: with no routing configured, BIRD isn't running" "" "$(pb 'pidof bird')"
check "and nothing from the peer is in the kernel" "" "$(pb "ip route show $P4; ip -6 route show $P6")"

note "BGP to the peer on each family"
fid=$(fl add /routing/filter chain=from-peer action=accept | idof)
iid=$(fl add /routing/bgp/instance name=edge as=64512 | idof)
[ -n "$fid" ] && [ -n "$iid" ] && pass "a filter and an instance added" || fail "filter '$fid', instance '$iid'"
for p in "r4 $RUN4" "r6 $RUN6"; do
	set -- $p
	id=$(fl add /routing/bgp/peer name=$1 instance=$iid remote-address=$2 remote-as=64500 in-filter=from-peer guard-special-purpose=no | idof)
	[ -n "$id" ] && pass "peer $1 added" || fail "peer $1 not added"
done
# The peer's prefixes are documentation ranges, which the special-purpose guard would drop (W-BGP-GUARD).
out=$(fl commit message=bgp acknowledge=W-BGP-GUARD)
echo "$out" | tail -3
check_has "the commit goes through" '"rev"' "$out"
check_hasnt "and refuses nothing" "error" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 90 ]; do
	[ "$(pb "birdc -s /run/flintwall/bird/bird.ctl show protocols 2>/dev/null | grep -c Established")" = 2 ] && break
	sleep 3
done
check_has "BIRD is running" "bird" "$(pb 'ps -o comm | grep -x bird')"
check_has "and answers on its control socket" "Daemon is up and running" "$(pb 'birdc -s /run/flintwall/bird/bird.ctl show status 2>&1')"
protos=$(pb 'birdc -s /run/flintwall/bird/bird.ctl show protocols 2>&1')
echo "$protos"
check "both sessions are established, on the box" 2 "$(echo "$protos" | grep -c Established)"
check "control: and on the peer, b4" 1 "$(pctl show protocols b4 | grep -c Established)"
check "control: and on the peer, b6" 1 "$(pctl show protocols b6 | grep -c Established)"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 30 ]; do
	[ -n "$(pb "ip route show $P4; ip -6 route show $P6")" ] && break
	sleep 2
done
r4=$(pb "ip route show $P4")
r6=$(pb "ip -6 route show $P6")
echo "$r4"
echo "$r6"
check_has "the peer's IPv4 prefix is in the kernel, via the peer" "via $RUN4" "$r4"
check_has "the peer's IPv6 prefix is in the kernel, via the peer" "via $RUN6" "$r6"
check "control: BIRD says it imported each, IPv4" 1 "$(pb "birdc -s /run/flintwall/bird/bird.ctl show route $P4 2>&1" | grep -c "$P4")"
check "control: and IPv6" 1 "$(pb "birdc -s /run/flintwall/bird/bird.ctl show route $P6 2>&1" | grep -c "$P6")"
check "the core's session view says Established for both" 2 "$(fl get /routing/bgp/session | grep -c '"state": "Established"')"

note "BIRD's run directory is its own; the core's stays root's (A-1961)"
check "/run/flintwall is root's, 755" "root 755" "$(pb 'stat -c "%U %a" /run/flintwall')"
check "the API socket is root's" root "$(pb 'stat -c %U /run/flintwall/api.sock')"
check "BIRD's directory is its user's" bird "$(pb 'stat -c %U /run/flintwall/bird')"
check "and its control socket is in it" 0 "$(pb 'test -S /run/flintwall/bird/bird.ctl; echo $?')"
check "nothing else in /run/flintwall is BIRD's user's" /run/flintwall/bird "$(pb 'find /run/flintwall -maxdepth 1 -user bird')"

note "BGP removed: BIRD stops and its routes leave the kernel"
for path in /routing/bgp/peer /routing/bgp/instance /routing/filter; do
	for id in $(fl get $path | tr -d ' ,"' | grep '^id:' | cut -d: -f2); do
		fl remove $path $id >/dev/null
	done
done
out=$(fl commit message=no-bgp)
check_has "the commit goes through" '"rev"' "$out"
check_hasnt "and refuses nothing" "error" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 60 ]; do
	[ -z "$(pb 'pidof bird')" ] && break
	sleep 2
done
check "BIRD has stopped" "" "$(pb 'pidof bird')"
check "and its routes are gone, both families" "" "$(pb "ip route show $P4; ip -6 route show $P6")"
check "control: the peer is still running, so the sessions ended at the box" 1 "$([ -s $PEER/pid ] && kill -0 "$(cat $PEER/pid)" 2>/dev/null && echo 1)"
results

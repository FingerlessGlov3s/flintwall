#!/bin/sh
# The management port brought into the model on a box updated from a release before it, then used as one of two
# WANs (T-MGMT-5; A-5131 to A-5134, A-121). The box is installed from the older image (FROM), with a static management
# address and a gateway on each family, and updated to this build (GOOD) through the product's own flow. Then:
#   upgraded      management-from stays boot; the boot's defaults are in the kernel with protocol 243; management
#                 is reached on both families; a boot default someone deletes is put back by the core
#   the F4 case   a default of the config's own through the management gateway installs beside the boot's and
#                 is behind it, as the boot's metric is lower (the route view says boot-route; it said higher-metric before, with
#                 no way out); adding it
#                 needs a confirm (deny without, the positive control with)
#   adoption      the address rows and management-from=config: refused without a confirm, applied with one, with
#                 no lost ping on either family; afterwards only the config's defaults are in the kernel, and the
#                 same after a reboot
#   two WANs      a second WAN on eth1, each default with a check on a target beyond its gateway; W-MGMT-1 shown
#                 for the management default alone and not with the second WAN; the management target fails:
#                 traffic moves to WAN2 on both families, management from beyond the gateway still answers and its
#                 replies leave by the management port (the return path), then failback
#   rollback      to the config from before adoption: management-from is boot again and the boot's defaults are
#                 back in the kernel; management reached on both families
# Every expected value is written here from the decision, not read from the box.
#
# Needs: a prepare of the OLDER image as FROM and this build's releases (the updates stage, GOOD) in
# $WORK/releases, as test 72. FROM_IMAGE=1 says that the older image is there.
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
GW6=${GW6:-2001:db8:90::1}
need_checks 70
if [ -z "${FROM_IMAGE:-}" ]; then
	skipped "this test installs the image of a build from before the management port was in the model; run it with FROM_IMAGE=1 after a prepare of that image"
fi
[ "$IMG_VERSION" = "$FROM" ] || { fail "prepare fetched $IMG_VERSION's image, and this test starts from $FROM: run prepare with VERSION=$FROM"; results; }
REL=$WORK/releases
[ -s "$REL/lab.pub" ] && [ -s "$REL/flintwall-$GOOD-x86_64.fwi" ] || { fail "no $REL/lab.pub and flintwall-$GOOD-x86_64.fwi: run the updates stage"; results; }

# The runner's side: WAN2's gateway on vmbr902, and the probe and data targets on its loopback, on both families.
#   198.51.100.1 / 2001:db8:fe::1   the management default's check target (taken away to fail that path)
#   198.51.100.2 / 2001:db8:fe::2   WAN2's check target
#   198.51.100.7 / 2001:db8:fe::7   a data target
#   198.51.100.9 / 2001:db8:fe::9   a management client beyond the gateway
lab_up() {
	ip addr replace 10.92.0.1/24 dev vmbr902
	ip -6 addr replace 2001:db8:92::1/64 dev vmbr902 nodad
	for a in 1 2 7 9; do
		ip addr replace "198.51.100.$a/32" dev lo
		ip -6 addr replace "2001:db8:fe::$a/128" dev lo nodad
	done
}
lab_down() {
	ip addr del 10.92.0.1/24 dev vmbr902 2>/dev/null
	ip -6 addr del 2001:db8:92::1/64 dev vmbr902 2>/dev/null
	for a in 1 2 7 9; do
		ip addr del "198.51.100.$a/32" dev lo 2>/dev/null
		ip -6 addr del "2001:db8:fe::$a/128" dev lo 2>/dev/null
	done
}
trap 'lab_down' EXIT
trap 'exit 1' INT TERM HUP

note "a fresh install of the older image $FROM, static management on IPv4 and IPv6, each with a gateway"
ip -6 addr replace "${HOST6:-2001:db8:90::1}/64" dev vmbr90 nodad
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
PASS_HASH=$(test_password_hash)
export PASS_HASH
install_and_boot "mgmt-ipv6=$BOX6/64" "mgmt-gateway6=$GW6" || results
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
get() { box "flint $1 2>&1" | tr -d '\r' | head -1; }
kernel() { box "ip $1 route show default table main" | tr -d '\r'; }
running_rev() { box 'flint whoami-status' | sed -n 's/.*"running": *\([0-9]*\).*/\1/p'; }
# acks <dry run's text>: the W- and N- codes it asks to acknowledge, comma-joined, W-BAK-1 always
acks() { printf '%s\n' "$1" | grep -a -o 'W-[A-Z0-9]*-[0-9A-Z]*' | sort -u | tr '\n' ',' | sed 's/,$//;s/^/W-BAK-1,/;s/,$//'; }
# v6 <text>: the first user's CLI over IPv6 answers
v6up() { ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1; }
BOOTPROTO='proto (243|flintwall-boot)'

note "update to $GOOD (this build), and keep it"
box "/usr/sbin/fw-update trust-key '$(cat "$REL/lab.pub")' -channels testing -index -name lab" >/dev/null && pass "lab key trusted" || fail "trust-key"
box "cat >$STAGE/$FILE" <"$REL/$FILE"
printf '/system/update set reboot-delay=5s confirm=manual\n/commit message="update settings"\n' | session | grep -q "rc=0" && pass "settings committed" || fail "update settings"
out=$(cli /system/update install file=$FILE ack=no-watchdog)
check_has "install is accepted" "rc=0" "$out"
wait_state armed 300 && pass "armed" || fail "not armed: $(state)"
expect_new_boot
wait_down 200 && pass "the box went down after the delay" || fail "the box did not reboot"
wait_ssh 400 && pass "back up" || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "running $GOOD" "$B" "$(root_now)"
wait_state on-trial 120 && pass "on trial" || fail "state is $(state), not on-trial"
check_has "on trial: management on IPv6" "NAME" "$(v6up)"
out=$(cli /system/update keep)
check_has "keep is accepted" "rc=0" "$out"
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 200 ]; do
	case $(state) in idle*) break ;; esac
	sleep 5
done
check "idle after keep" idle "$(state)"
REV0=$(running_rev)
note "the running revision before anything of this test: $REV0"

note "upgraded: management-from stays boot, and the boot keeps the port"
check "management-from is boot on an upgraded box" boot "$(get '/ip/settings get management-from')"
check "no address rows were made by the update" 0 "$(box 'flint /ip/address print 2>&1' | grep -a -c '10.90.0.11')"
K4=$(kernel -4)
K6=$(kernel -6)
echo "$K4" | sed 's/^/    kernel v4: /'
echo "$K6" | sed 's/^/    kernel v6: /'
check "IPv4: the boot's default, with protocol 243" 1 "$(printf '%s\n' "$K4" | grep -E -c "default via 10.90.0.1 dev eth0 $BOOTPROTO")"
check "IPv6: the boot's default, with protocol 243, at 1024" 1 "$(printf '%s\n' "$K6" | grep -E -c "default via $GW6 dev eth0 $BOOTPROTO metric 1024")"
check "IPv4: root answers" ok "$(box 'echo ok' | tr -d '\r')"
check_has "IPv6: the first user's CLI answers" "NAME" "$(v6up)"

note "boot mode: a boot default deleted by hand is put back by the core"
box "ip route del default via 10.90.0.1 dev eth0 proto 243; ip -6 route del default via $GW6 dev eth0 proto 243" >/dev/null 2>&1
check "IPv4: the boot default is gone (the control: the deletion happened)" 0 "$(kernel -4 | grep -E -c "$BOOTPROTO")"
# A route event, or the next verify pass, brings it back.
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 120 ]; do
	[ "$(kernel -4 | grep -E -c "$BOOTPROTO")" = 1 ] && [ "$(kernel -6 | grep -E -c "$BOOTPROTO")" = 1 ] && break
	sleep 3
done
note "put back after $(($(date +%s) - _t)) s"
check "IPv4: the core put the boot default back" 1 "$(kernel -4 | grep -E -c "default via 10.90.0.1 dev eth0 $BOOTPROTO")"
check "IPv6: the core put the boot default back" 1 "$(kernel -6 | grep -E -c "default via $GW6 dev eth0 $BOOTPROTO")"

note "the F4 case: the config's own default through the management gateway, in boot mode"
ROWS='/ip/route add dst-address=0.0.0.0/0 gateway=10.90.0.1 comment=mgmt4
/ipv6/route add dst-address=::/0 gateway='"$GW6"' comment=mgmt6'
# On an upgraded box no row has the port's address, so the commit's own check can't see what reaches the gateway
# and warns (W-ROUTE-RESOLVE), though the kernel reaches it. The warnings are read from a dry run and
# acknowledged, so what refuses the commit below is the confirm alone.
dry=$(printf '%s\n/commit check\n/discard\n' "$ROWS" | session)
ACK4=$(acks "$dry")
note "acknowledged: $ACK4"
out=$(printf '%s\n/commit message="defaults through the management port" acknowledge=%s\n/discard\n' "$ROWS" "$ACK4" | session)
echo "$out" | grep -a 'E-CONFIRM-1\|default route' | head -4 | cut -c1-240 | sed 's/^/    /'
check_has "deny: a default out of the management port needs a confirm" "E-CONFIRM-1" "$out"
check_has "and the refusal says why" "default route" "$out"
out=$(printf '%s\n/commit confirm=5m message="defaults through the management port" acknowledge=%s\n/confirm\n' "$ROWS" "$ACK4" | session)
check_has "the positive control: with a confirm it applies" "rc=0" "$out"
check_hasnt "and is not refused" "E-CONFIRM-1" "$out"
sleep 3
K4=$(kernel -4)
K6=$(kernel -6)
echo "$K4" | sed 's/^/    kernel v4: /'
check "IPv4: the boot's default stays" 1 "$(printf '%s\n' "$K4" | grep -E -c "$BOOTPROTO")"
check "IPv4: the config's is beside it at 1000" 1 "$(printf '%s\n' "$K4" | grep -c 'proto static metric 1000')"
check "IPv6: the config's is beside the boot's" 1 "$(printf '%s\n' "$K6" | grep -c 'proto static metric 1000')"

note "adoption: the address rows and management-from=config"
ADOPT='/ip/address add address=10.90.0.11/24 interface=eth0 comment=mgmt-addr4
/ipv6/address add address='"$BOX6"'/64 interface=eth0 no-dad=yes comment=mgmt-addr6
/ip/settings set management-from=config'
dry=$(printf '%s\n/commit check\n/discard\n' "$ADOPT" | session)
ACKA=$(acks "$dry")
note "acknowledged: $ACKA"
out=$(printf '%s\n/commit message="adopt the management port" acknowledge=%s\n/discard\n' "$ADOPT" "$ACKA" | session)
check_has "deny: adoption without a confirm is refused" "E-CONFIRM-1" "$out"
check_has "and names management-from" "management-from" "$out"
ping -i 0.2 -c 150 -W 1 10.90.0.11 >"$WORK/p4.txt" 2>&1 &
P4=$!
ping -6 -i 0.2 -c 150 -W 1 "$BOX6" >"$WORK/p6.txt" 2>&1 &
P6=$!
sleep 3
out=$(printf '%s\n/commit confirm=5m message="adopt the management port" acknowledge=%s\n/confirm\n' "$ADOPT" "$ACKA" | session)
check_has "the positive control: adoption with a confirm applies" "rc=0" "$out"
wait $P4 $P6
loss4=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$WORK/p4.txt")
loss6=$(sed -n 's/.* \([0-9.]*\)% packet loss.*/\1/p' "$WORK/p6.txt")
check "IPv4: no ping lost across adoption" 0 "$loss4"
check "IPv6: no ping lost across adoption" 0 "$loss6"
check "management-from is config" config "$(get '/ip/settings get management-from')"
K4=$(kernel -4)
K6=$(kernel -6)
echo "$K4" | sed 's/^/    kernel v4: /'
echo "$K6" | sed 's/^/    kernel v6: /'
check "IPv4: the boot's default is gone" 0 "$(printf '%s\n' "$K4" | grep -E -c "$BOOTPROTO")"
check "IPv4: one default, the config's" 1 "$(printf '%s\n' "$K4" | grep -c 'default via 10.90.0.1 dev eth0 proto static metric 1000')"
check "IPv6: the boot's default is gone" 0 "$(printf '%s\n' "$K6" | grep -E -c "$BOOTPROTO")"
check "IPv6: one default, the config's" 1 "$(printf '%s\n' "$K6" | grep -c "default via $GW6 dev eth0 proto static metric 1000")"
check_has "IPv4 address still there" "10.90.0.11/24" "$(box 'ip -4 addr show dev eth0')"

note "a reboot with management-from=config"
reboot_box "adopted"
wait_ssh 300 || { fail "no SSH after the reboot"; results; }
wait_settled 120
check "after the reboot, IPv4: no boot default" 0 "$(kernel -4 | grep -E -c "$BOOTPROTO")"
check "after the reboot, IPv4: the config's default" 1 "$(kernel -4 | grep -c 'proto static metric 1000')"
check "after the reboot, IPv6: no boot default" 0 "$(kernel -6 | grep -E -c "$BOOTPROTO")"
check "after the reboot, IPv6: the config's default" 1 "$(kernel -6 | grep -c 'proto static metric 1000')"
check_has "after the reboot: IPv6 management" "NAME" "$(v6up)"

note "two WANs: WAN2 on eth1, each default with a check beyond its gateway"
lab_up
CHECKS='/interface/ethernet add default-name=eth1
/firewall/zone add name=wan2 interfaces=eth1
/ip/address add address=10.92.0.11/24 interface=eth1
/ipv6/address add address=2001:db8:92::11/64 interface=eth1 no-dad=yes
/routing/check add name=via-mgmt4 type=icmp target=198.51.100.1 gateway=10.90.0.1 interval=1s fail-threshold=2 recover-threshold=1
/routing/check add name=via-mgmt6 type=icmp target=2001:db8:fe::1 gateway=2001:db8:90::1 interval=1s fail-threshold=2 recover-threshold=1
/routing/check add name=via-wan4 type=icmp target=198.51.100.2 gateway=10.92.0.1 interval=1s fail-threshold=2 recover-threshold=1
/routing/check add name=via-wan6 type=icmp target=2001:db8:fe::2 gateway=2001:db8:92::1 interval=1s fail-threshold=2 recover-threshold=1
/ip/route set where comment=mgmt4 check=via-mgmt4
/ipv6/route set where comment=mgmt6 check=via-mgmt6'
WAN2='/ip/route add dst-address=0.0.0.0/0 gateway=10.92.0.1 distance=2 check=via-wan4 comment=wan2-4
/ipv6/route add dst-address=::/0 gateway=2001:db8:92::1 distance=2 check=via-wan6 comment=wan2-6'
alone=$(printf '%s\n/commit check\n/discard\n' "$CHECKS" | session)
echo "$alone" | grep -a 'W-MGMT-1' | head -2 | cut -c1-240 | sed 's/^/    /'
check_has "W-MGMT-1: a checked management default alone warns" "W-MGMT-1" "$alone"
both=$(printf '%s\n%s\n/commit check\n/discard\n' "$CHECKS" "$WAN2" | session)
check_hasnt "the near miss: with WAN2's defaults it doesn't" "W-MGMT-1" "$both"
out=$(printf '%s\n%s\n/commit confirm=5m message="two WANs" acknowledge=%s\n/confirm\n' "$CHECKS" "$WAN2" "$(acks "$both")" | session)
echo "$out" | tail -4 | cut -c1-240 | sed 's/^/    /'
check_has "two WANs committed" "rc=0" "$out"
sleep 8
via() { box "ip $1 route get $2" | tr -d '\r' | grep -a -o 'dev [a-z0-9]*' | head -1; }
K4=$(kernel -4)
echo "$K4" | sed 's/^/    kernel v4: /'
check "IPv4: the data target leaves by the management port" "dev eth0" "$(via -4 198.51.100.7)"
check "IPv6: the data target leaves by the management port" "dev eth0" "$(via -6 2001:db8:fe::7)"
check "IPv4: WAN2's default is in, behind (metric 2000)" 1 "$(printf '%s\n' "$K4" | grep -c 'via 10.92.0.1 dev eth1 proto static metric 2000')"
check_has "IPv4: the data target answers" " 0% packet loss" "$(box 'ping -c 2 -W 2 198.51.100.7')"
check_has "IPv6: the data target answers" " 0% packet loss" "$(box 'ping -6 -c 2 -W 2 2001:db8:fe::7')"

note "the management path's target fails: traffic moves to WAN2"
ip addr del 198.51.100.1/32 dev lo
ip -6 addr del 2001:db8:fe::1/128 dev lo
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 60 ]; do
	[ "$(via -4 198.51.100.7)" = "dev eth1" ] && [ "$(via -6 2001:db8:fe::7)" = "dev eth1" ] && break
	sleep 1
done
note "moved after $(($(date +%s) - _t)) s"
check "IPv4: the data target now leaves by WAN2" "dev eth1" "$(via -4 198.51.100.7)"
check "IPv6: the data target now leaves by WAN2" "dev eth1" "$(via -6 2001:db8:fe::7)"
check_has "IPv4: and answers" " 0% packet loss" "$(box 'ping -c 2 -W 2 198.51.100.7')"
check_has "IPv6: and answers" " 0% packet loss" "$(box 'ping -6 -c 2 -W 2 2001:db8:fe::7')"
check "IPv4: the management default is out of main" 0 "$(kernel -4 | grep -c 'via 10.90.0.1')"
check "IPv4: management on the port's own network still answers" ok "$(box 'echo ok' | tr -d '\r')"

# A management client beyond the gateway: an SSH banner from the box to 198.51.100.9 (and 2001:db8:fe::9), with a
# capture on each of the runner's sides counting the box's replies. The return path keeps them on the port they
# came in by, eth0 (vmbr90); none may leave by WAN2 (vmbr902).
banner() { # <client address> <box address>
	python3 - "$1" "$2" <<'PYEOF'
import socket, sys
src, dst = sys.argv[1], sys.argv[2]
af = socket.AF_INET6 if ':' in dst else socket.AF_INET
s = socket.socket(af, socket.SOCK_STREAM)
s.settimeout(5)
try:
    s.bind((src, 0)); s.connect((dst, 22)); print(s.recv(7).decode(errors='replace'))
except Exception as e:
    print('none', e)
PYEOF
}
for fam in 4 6; do
	if [ $fam = 4 ]; then cl=198.51.100.9 bx=10.90.0.11 f=ip; else cl=2001:db8:fe::9 bx=$BOX6 f=ip6; fi
	timeout 8 tcpdump -n -i vmbr90 -c 50 "$f src $bx and dst $cl" >"$WORK/cap90.txt" 2>/dev/null &
	c1=$!
	timeout 8 tcpdump -n -i vmbr902 -c 50 "$f src $bx and dst $cl" >"$WORK/cap902.txt" 2>/dev/null &
	c2=$!
	sleep 1.5
	got=$(banner "$cl" "$bx")
	wait $c1 $c2
	check "IPv$fam: management from beyond the gateway answers, with WAN2 the default" "SSH-2.0" "$got"
	check "IPv$fam: its replies leave by the management port (packets seen on its side)" 1 "$([ "$(grep -c . "$WORK/cap90.txt")" -gt 0 ] && echo 1)"
	check "IPv$fam: and none by WAN2" 0 "$(grep -c . "$WORK/cap902.txt")"
done

note "failback"
ip addr replace 198.51.100.1/32 dev lo
ip -6 addr replace 2001:db8:fe::1/128 dev lo nodad
_t=$(date +%s)
while [ $(($(date +%s) - _t)) -lt 60 ]; do
	[ "$(via -4 198.51.100.7)" = "dev eth0" ] && [ "$(via -6 2001:db8:fe::7)" = "dev eth0" ] && break
	sleep 1
done
note "back after $(($(date +%s) - _t)) s"
check "IPv4: the data target leaves by the management port again" "dev eth0" "$(via -4 198.51.100.7)"
check "IPv6: the data target leaves by the management port again" "dev eth0" "$(via -6 2001:db8:fe::7)"
check_has "IPv4: and answers" " 0% packet loss" "$(box 'ping -c 2 -W 2 198.51.100.7')"
check_has "IPv6: and answers" " 0% packet loss" "$(box 'ping -6 -c 2 -W 2 2001:db8:fe::7')"
# The control for the move: WAN2's target failing alone moves nothing.
ip addr del 198.51.100.2/32 dev lo
sleep 6
check "the control: WAN2's target failing leaves the management port the way out" "dev eth0" "$(via -4 198.51.100.7)"
ip addr replace 198.51.100.2/32 dev lo

note "rollback to the config from before adoption (revision $REV0)"
dry=$(printf '/rollback to=%s check\n' "$REV0" | session)
out=$(printf '/rollback to=%s acknowledge=%s\n' "$REV0" "$(acks "$dry")" | session)
echo "$out" | tail -4 | cut -c1-240 | sed 's/^/    /'
check_has "the rollback applies, with no confirm asked for" "rc=0" "$out"
sleep 5
check "management-from is boot again" boot "$(get '/ip/settings get management-from')"
K4=$(kernel -4)
K6=$(kernel -6)
echo "$K4" | sed 's/^/    kernel v4: /'
echo "$K6" | sed 's/^/    kernel v6: /'
check "IPv4: the boot's default is back" 1 "$(printf '%s\n' "$K4" | grep -E -c "default via 10.90.0.1 dev eth0 $BOOTPROTO")"
check "IPv6: the boot's default is back" 1 "$(printf '%s\n' "$K6" | grep -E -c "default via $GW6 dev eth0 $BOOTPROTO")"
check "IPv4: none of the config's defaults stays" 0 "$(printf '%s\n' "$K4" | grep -c 'proto static')"
check "IPv6: none of the config's defaults stays" 0 "$(printf '%s\n' "$K6" | grep -c 'proto static')"
check_has "the management address stays" "10.90.0.11/24" "$(box 'ip -4 addr show dev eth0')"
check "IPv4: root answers" ok "$(box 'echo ok' | tr -d '\r')"
check_has "IPv6: the first user's CLI answers" "NAME" "$(v6up)"

results

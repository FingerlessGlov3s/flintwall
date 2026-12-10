#!/bin/sh
# Owed box checks of the platform, auth and WAN reviews, on one fresh install of $FROM (single disk):
#   A-3293    W-LOG-7 on a real /proc/meminfo: two memory queues of a million lines on a 4 GiB box are warned
#             about at the commit (control: small queues are not), and the box's own figure is the one in the text
#   the web service's content security policy names connect-src 'self' on both families, the
#             sandbox (seccomp mode 2, test 13) is read there; a page that opens a socket does not exist yet, so
#             what a browser makes of wss: has no page to run on
#   48 wrong current-password checks at once, as a logged-in web session's requests and as CLI sessions:
#             the core's high-water memory, whether it keeps its pid and whether it answers afterwards; the
#             control is one such request, which is refused as the wrong password
#   A DHCP lease with option 26 on a VLAN: 1400 (taken, read from the kernel's MTU), then 9000 (more
#             than the parent allows: not applied, no failsafe), a commit in between, and a reboot inside the lease
#             (the box comes back with its config and no failsafe). Option 26 is an IPv4 option: IPv6 has no part,
#             the box's management reads over IPv6 stand as the control for the box being up
#   DHCP6     HA-STANDBY-DHCP6-1's cause, on a plain box: a DHCPv6 server on the management port answers a
#             Solicit from the runner with an Advertise (read from a capture on the runner)
# The checks read the kernel and the wire.
#
# Needs the releases test 19 does (run-all.sh's updates stage).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
need_checks 33

fresh_install "module-lock=no" || results
fl() { box "flint $* 2>&1"; }
# cs <message> <line>...: the lines and a commit as one session; if the commit asks for acknowledgements, once more with them
cs() {
	_msg=$1
	shift
	_try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\"" '/confirm' | session)
	_ack=$(echo "$_try" | sed -n 's/.*\/commit acknowledge=\([A-Za-z0-9,-]*\).*/\1/p' | head -1)
	if [ -n "$_ack" ]; then _try=$(printf '%s\n' "$@" "/commit confirm=5m message=\"$_msg\" acknowledge=$_ack" '/confirm' | session); fi
	echo "$_try"
}

note "A-3293: W-LOG-7 on the box's real memory"
mem=$(box "awk '/^MemTotal/ { print \$2 }' /proc/meminfo")
echo "    MemTotal $mem kB"
out=$(cs "small queues" '/system/logging/action add name=q1 target=remote remote=192.0.2.9 remote-protocol=udp queue-to-disk=no queue-size=1000')
echo "      $(echo "$out" | tail -2 | tr '\n' ' ' | cut -c1-200)"
check_has "control: the small queue is committed" "rc=0" "$out"
check_hasnt "control: small queues are not warned about" "W-LOG-7" "$out"
out=$(printf '%s\n' '/system/logging/action set q1 queue-size=1000000' '/system/logging/action add name=q2 target=remote remote=192.0.2.10 remote-protocol=udp queue-to-disk=no queue-size=1000000' '/commit message="big queues"' | session)
echo "$out" | grep -a "W-LOG-7" | head -2 | cut -c1-400 | sed 's/^/      /'
check_has "two queues of a million lines are warned about" "W-LOG-7" "$out"
want=$(( (mem / 1024 / 2 > 1024 ? mem / 1024 / 2 : 1024) ))
check_has "the text names the limit this box's memory gives (half of it, at least 1 GiB)" "$want MiB" "$out"
out=$(cs "queue removed" '/system/logging/action remove q1')
check_has "the queue is removed again" "rc=0" "$out"

note "the web service's content security policy"
for t in "https://$BOX/" "https://[$BOX6]/"; do
	h=$(curl -sk -m 10 -D - -o /dev/null "$t" | tr -d '\r')
	csp=$(echo "$h" | grep -i '^content-security-policy')
	echo "      $t: $csp" | cut -c1-260
	check_has "$t: the policy has connect-src 'self'" "connect-src 'self'" "$csp"
	check_hasnt "$t: control: and no wildcard connect source" "connect-src *" "$csp"
done
wp=$(box 'pidof flintwall-web' | awk '{print $1}')
check "the web process runs under its sandbox (Seccomp: 2)" 2 "$(box "sed -n 's/^Seccomp:[[:space:]]*//p' /proc/${wp:-0}/status")"

note "48 wrong current-password checks at once"
PW=$(test_password)
cpid=$(box 'pidof flintwalld | awk "{print \$1}"')
hwm() { box "sed -n 's/^VmHWM:[[:space:]]*\\([0-9]*\\) kB/\\1/p' /proc/$cpid/status"; }
rss() { box "sed -n 's/^VmRSS:[[:space:]]*\\([0-9]*\\) kB/\\1/p' /proc/$cpid/status"; }
echo "    core pid $cpid, VmRSS $(rss) kB, VmHWM $(hwm) kB before"
H0=$(hwm)
# one request on its own is the control: it is refused as a wrong password, and takes the hash's time
jar=$WORK/web-cookies
rm -f "$jar"
code=$(curl -sk -m 20 -c "$jar" -o /dev/null -w '%{http_code}' --data-urlencode "name=admin" --data-urlencode "password=$PW" "https://$BOX/login")
echo "    web login: $code"
case $code in 200 | 303) pass "a web login with the right password is taken ($code)" ;; *) fail "the web login answered $code" ;; esac
csrf=$(curl -sk -m 20 -b "$jar" -L "https://$BOX/login" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
echo "    csrf token found: $([ -n "$csrf" ] && echo yes || echo no)"
[ -n "$csrf" ] && pass "the page without script, at /login, gives a signed-in session its token" || fail "no token on the page at /login: the wrong-password checks below would be refused for want of one"
webcall() { # <current password> -> http code
	curl -sk -m 120 -b "$jar" -o /dev/null -w '%{http_code}' -H "X-Flintwall-CSRF: $csrf" -H 'Content-Type: application/json' \
		-d "{\"current-password\":\"$1\",\"password\":\"Never-Used-Aa1-x\"}" "https://$BOX/rest/system/user/admin/action/set-password"
}
wc1=$(webcall wrong-web-one)
echo "    control: one web request with a wrong current password: $wc1"
case $wc1 in 4*) pass "control: the web request is refused ($wc1)" ;; *) fail "control: the web request answered $wc1" ;; esac
t0=$(date +%s)
one=$(admin '/system/user set-password admin current-password=wrong-one password=Never-Used-Aa1-x' 2>&1)
echo "      control: $(echo "$one" | tail -1 | cut -c1-160)"
case "$one" in
*"doesn't match"* | *"incorrect"* | *"wrong"* | *"current password"* | *E-*) pass "control: a wrong current password is refused" ;;
*) fail "control: the wrong current password was not refused: $one" ;;
esac
i=0
: >$WORK/p9web.codes
while [ $i -lt 48 ]; do
	{ webcall "wrong-$i" >>$WORK/p9web.codes; echo >>$WORK/p9web.codes; } &
	i=$((i + 1))
done
wait
echo "    web answers: $(sort $WORK/p9web.codes | uniq -c | tr '\n' ' ')"
# 50 CLI sessions at once as the first user: five SSH connections of ten sessions each, so sshd's limit on
# connections that have not logged in does not decide how many reach the core
m=0
while [ $m -lt 5 ]; do
	ssh $SSH_OPTS -o ControlMaster=yes -o ControlPath=$WORK/p9cm$m -o ControlPersist=120 -fN "$ADMIN@$BOX"
	m=$((m + 1))
done
i=0
: >$WORK/p9cli.out
while [ $i -lt 50 ]; do
	{ ssh $SSH_OPTS -o ControlPath=$WORK/p9cm$((i % 5)) "$ADMIN@$BOX" "/system/user set-password admin current-password=wrong-$i password=Never-Used-Aa1-x" 2>&1 | tail -1 >>$WORK/p9cli.out; } &
	i=$((i + 1))
done
wait
echo "    CLI answers: $(sed 's/^error: E-[A-Z0-9-]* [^ ]* //' $WORK/p9cli.out | sort | uniq -c | tr '\n' ' ' | cut -c1-300)"
m=0
while [ $m -lt 5 ]; do ssh -o ControlPath=$WORK/p9cm$m -O exit "$ADMIN@$BOX" >/dev/null 2>&1; m=$((m + 1)); done
echo "    the sessions took $(($(date +%s) - t0)) s"
sleep 20
H1=$(hwm)
echo "    VmHWM $H0 kB before, $H1 kB after; VmRSS now $(rss) kB"
check "the core kept its pid (it was not killed)" "$cpid" "$(box 'pidof flintwalld | awk "{print \$1}"')"
check_has "and answers afterwards, over IPv6" "NAME" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"
[ "${H1:-0}" -lt 1500000 ] && pass "the core's high-water memory stays under 1.5 GiB ($H1 kB)" || fail "the core's high-water memory is $H1 kB"

note "option 26 on a VLAN, and a reboot inside the lease"
VP=$(box "ip -o link | awk -F': ' -v m=$(mac_of net1) '\$0 ~ m { print \$2 }' | head -1")
echo "    the VLAN's parent on the box: $VP"
box "ip link set $VP up"
RV=${RUNNER_VLAN_DEV:-vmbr902}
ip link del $RV.7 2>/dev/null
ip link add link $RV name $RV.7 type vlan id 7
ip link set $RV.7 up
ip addr replace 10.97.0.1/24 dev $RV.7
dm_start() { # <option 26 value>
	dm_stop
	dnsmasq --conf-file=/dev/null --port=0 --no-daemon --interface=$RV.7 --bind-interfaces --dhcp-range=10.97.0.50,10.97.0.60,10m \
		--dhcp-option=26,"$1" --dhcp-leasefile=$WORK/p9dm.leases --log-dhcp >$WORK/p9dm.log 2>&1 &
	echo $! >$WORK/p9dm.spawn
	sleep 2
}
dm_stop() {
	if [ -s $WORK/p9dm.spawn ] && ps -o args= -p "$(cat $WORK/p9dm.spawn)" 2>/dev/null | grep -q dnsmasq; then kill "$(cat $WORK/p9dm.spawn)"; fi
	rm -f $WORK/p9dm.spawn
	rm -f $WORK/p9dm.pid $WORK/p9dm.leases
	sleep 1
}
trap 'dm_stop; ip link del $RV.7 2>/dev/null; vm_unlock' EXIT
# The count of failsafe alarms in the health answer, which is {"rows": [...]}. An answer that is not
# that (a failed ssh call, a core that did not answer, an error text) counts as "unread", which no check expects,
# where it used to count 0 and pass. The row's id is read as the health answer writes it ("id": "failsafe"), and
# the three checks that follow run the same function on an answer that has the alarm, one that has not and a
# failed one.
failsafe_count() {
	_h=$(cat)
	case "$_h" in
	*'"rows"'*) printf '%s
' "$_h" | grep -c '"id": *"failsafe"' ;;
	*) echo unread ;;
	esac
}
failsafe() { box 'flint get /system/health 2>&1' | failsafe_count; }
check "the failsafe count sees the alarm in a health answer (control)" 1 "$(printf '{\n  "rows": [\n    {\n      "id": "failsafe",\n      "severity": "critical"\n    }\n  ]\n}\n' | failsafe_count)"
check "and counts none in an answer without it" 0 "$(printf '{\n  "rows": [\n    {\n      "id": "ntp-no-source"\n    }\n  ]\n}\n' | failsafe_count)"
check "and an answer that is not a health answer is unread, not 0" unread "$(printf 'ssh: connect to host failed' | failsafe_count)"
dm_start 1400
out=$(cs "vlan lease" "/interface/ethernet add default-name=$VP" "/interface/vlan add name=wan7 parent=$VP vlan-id=7" '/ip/dhcp-client add interface=wan7 add-default-route=no use-peer-mtu=yes')
echo "$out" | tail -3 | sed 's/^/      /'
t=$(date +%s)
until box 'ip -4 addr show dev wan7 2>/dev/null' | grep -q 'inet 10.97' || [ $(($(date +%s) - t)) -gt 90 ]; do sleep 3; done
check_has "the VLAN leased an address" "10.97.0." "$(box 'ip -4 addr show dev wan7 2>&1')"
sleep 5
check "option 26 of 1400 is the kernel's MTU on the VLAN" 1400 "$(box 'cat /sys/class/net/wan7/mtu')"
check "no failsafe with it" 0 "$(failsafe)"
note "option 26 of 9000, more than the parent can carry (the lease is renewed at the boot below, which is where the offer is read)"
dm_start 9000
box "flint /ip/dhcp-client renew 2>&1; true" >/dev/null
t=$(date +%s)
while [ $(($(date +%s) - t)) -lt 90 ]; do
	[ "$(box 'cat /sys/class/net/wan7/mtu')" != 1400 ] && break
	sleep 3
done
echo "    the VLAN's MTU now: $(box 'cat /sys/class/net/wan7/mtu'); parent: $(box "cat /sys/class/net/$VP/mtu")"
mtu=$(box 'cat /sys/class/net/wan7/mtu')
[ "$mtu" -le "$(box "cat /sys/class/net/$VP/mtu")" ] && pass "the VLAN's MTU is not above its parent's ($mtu)" || fail "the VLAN has MTU $mtu above its parent's"
check "no failsafe with it" 0 "$(failsafe)"
out=$(cs "a commit with the lease in place" '/system/identity set name=fw-lease')
check_has "a commit with that lease in place goes through" "rc=0" "$out"
check "and no failsafe after it" 0 "$(failsafe)"
note "a reboot inside the lease"
expect_new_boot
box reboot >/dev/null 2>&1
wait_down 300 && wait_up 400 && pass "the box is back" || fail "the box is not back"
sleep 20
check_has "the config survived: the identity is the committed one" "fw-lease" "$(box 'flint get /system/identity 2>&1')"
check "no failsafe after the boot" 0 "$(failsafe)"
box 'flint get /system/health 2>&1' | grep -A3 '"cause": "the box is in its failsafe' | head -3 | sed 's/^/      /' 
check_has "the VLAN has its lease again (or still)" "10.97.0." "$(box 'ip -4 addr show dev wan7 2>&1')"
mtu2=$(box 'cat /sys/class/net/wan7/mtu')
echo "    the VLAN's MTU after the boot (the server still offers 9000): $mtu2"
[ "${mtu2:-0}" -ge 576 ] && [ "$mtu2" -le "$(box "cat /sys/class/net/$VP/mtu")" ] && pass "the VLAN's MTU is not above its parent's after the boot ($mtu2)" || fail "the VLAN's MTU after the boot: $mtu2"
check_has "control: the server's reply to the boot's request carried option 26 of 9000" "9000" "$(grep -a 'option: 26 mtu' $WORK/p9dm.log | tail -3)"
check_has "IPv6 management read answers" "fw-lease" "$(ADMIN_ADDR=$BOX6 admin '/system/identity print' 2>&1)"
dm_stop
ip link del $RV.7 2>/dev/null
trap 'vm_unlock' EXIT

note "HA-STANDBY-DHCP6-1 on a plain box: does a DHCPv6 server answer a Solicit"
IF=$(box "ip -o -4 addr | awk '/10.90.0.11/ { print \$2 }'")
# the server serves each /64 of the interface's configured addresses: one is added, as the lab's pair does on its LAN
out=$(cs "dhcpv6 server" "/ipv6/address add interface=$IF address=2001:db8:90::31/64 no-dad=yes" "/ipv6/dhcp-server add name=lan6 interface=$IF addresses=yes address-prefixes=global")
echo "$out" | tail -3 | sed 's/^/      /'
sleep 15
echo "    the server's row: $(box 'flint get /ipv6/dhcp-server 2>&1' | tr -d '\n ' | cut -c1-300)"
echo "    server state: $(box 'flint status /ipv6/dhcp-server lan6 2>&1' | grep -E 'state|reason|running|waiting' | head -4 | tr -d '\n')"
IF=$(box "ip -o -4 addr | awk '/10.90.0.11/ { print \$2 }'")
echo "    the server's socket: $(box 'ss -H -ulpn | grep ":547 "' | head -2 | tr -d '\n')"
echo "    the input chain's rules for 547:"
box 'nft list ruleset 2>&1 | grep -n "547"' | sed 's/^/      /'
solicit() { # -> the capture
	(timeout 14 tcpdump -n -l -i vmbr90 'udp port 546 or udp port 547' >$WORK/p9d6.cap 2>&1 &)
	sleep 2
	busybox udhcpc6 -i vmbr90 -f -q -n -t 2 -T 3 -s /bin/true >/dev/null 2>&1
	sleep 3
	cat $WORK/p9d6.cap
}
cap=$(solicit)
echo "$cap" | grep dhcp6 | head -4 | sed 's/^/      /'
check_has "the capture saw the Solicit (control)" "dhcp6 solicit" "$cap"
check_has "the server answers the Solicit with an Advertise, then the Request with a Reply" "dhcp6 advertise" "$cap"
check_has "and the Reply" "dhcp6 reply" "$cap"
check_has "control: the server's own socket is on the interface (kea listens on port 547)" "kea-dhcp6" "$(box 'ss -H -ulpn | grep ":547 "')"
case "$out" in *W-FW-11*) note "the commit warned W-FW-11 for this server although it answers: the warning was removed after this image was built (A-3565)" ;; esac
rm -f $WORK/p9d6.cap

results

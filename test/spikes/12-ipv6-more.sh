#!/bin/sh
# IPv6 sides of the partial reload, WireGuard and PPPoE spikes, plus what IPv6 alone can do wrong:
# an MTU under 1280, WireGuard's larger overhead, and PPP with no IPv4 at all.
#
# Run as root. See README.md. Needs wireguard-tools-wg, coreutils, ppp-daemon, ppp-pppoe, accel-ppp, dhcpcd.
. "$(dirname "$0")/lib.sh"

newns6() {
	newns "$1"
	ip netns exec "$1" sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0
}
loss_of() { awk -F', ' '/packet loss/ {print $3}' "$1" | cut -d% -f1; }

echo "======== Partial reload, IPv6 traffic and sets ========"
newns6 fwt-fw; newns6 fwt-client; newns6 fwt-net
in_fw sysctl -qw net.ipv6.conf.all.forwarding=1
link fwt-fw lan0 2001:db8:1::1/64 fwt-client c0 2001:db8:1::2/64
link fwt-fw wan0 2001:db8:2::1/64 fwt-net n0 2001:db8:2::2/64
ip -6 -n fwt-client route add default via 2001:db8:1::1
ip -6 -n fwt-net route add 2001:db8:1::/64 via 2001:db8:2::1
load_rules <<'EOF'
flush ruleset
table inet t {
	set dyn { type ipv6_addr; flags interval; elements = { 2001:db8:a::/48 } }
	counter r1 { }
	counter other { }
	chain forward { type filter hook forward priority 0; policy drop;
		iifname "lan0" oifname "wan0" jump pair_a
		iifname "wan0" oifname "lan0" jump pair_b
	}
	chain pair_a { ct state established,related accept; ct state new counter name r1 accept; }
	chain pair_b { ct state established,related counter name other accept; }
}
EOF
in_fw nft add element inet t dyn '{ 2001:db8:b::7 }'
P=/tmp/fwt-ping6.$$
ip netns exec fwt-client ping -6 -i 0.05 -c 300 2001:db8:2::2 >"$P" 2>&1 &
PID=$!; sleep 2
before=$(packets other); ct_a=$(in_fw conntrack -L -f ipv6 2>/dev/null | grep -c '2001:db8:2::2')
i=0; ok=0
while [ "$i" -lt 20 ]; do
	if in_fw nft -f - <<EOF
flush chain inet t pair_a
add rule inet t pair_a ct state established,related accept
add rule inet t pair_a ip6 daddr 2001:db8:c::$i drop comment "revision $i"
add rule inet t pair_a ct state new counter name r1 accept
EOF
	then ok=$((ok + 1)); fi
	i=$((i + 1)); sleep 0.1
done
wait "$PID"
[ "$ok" = 20 ] && pass "20 reloads applied" || fail "only $ok of 20 reloads applied"
in_fw nft list set inet t dyn | grep -q '2001:db8:b::7' && pass "a dynamic IPv6 entry survived" || fail "dynamic entry lost"
in_fw nft list set inet t dyn | grep -q '2001:db8:a::/48' && pass "a static IPv6 entry survived" || fail "static entry lost"
[ "$(packets other)" -gt "$before" ] && pass "the untouched chain kept counting" || fail "the untouched chain stopped"
ct_b=$(in_fw conntrack -L -f ipv6 2>/dev/null | grep -c '2001:db8:2::2')
[ "$ct_a" -gt 0 ] && [ "$ct_b" -gt 0 ] && pass "the IPv6 conntrack entry survived" || fail "conntrack entry lost ($ct_a to $ct_b)"
l=$(loss_of "$P"); rm -f "$P"; echo "loss: ${l:-unknown}%"
[ "${l:-100}" = 0 ] && pass "no IPv6 packets lost during reloads" || fail "${l:-all}% lost"
cleanup

echo "======== WireGuard, IPv6 inside and out ========"
modprobe wireguard
newns6 fwt-fw; newns6 fwt-a; newns6 fwt-b
link fwt-fw ua 2001:db8:10::1/64 fwt-a ua0 2001:db8:10::2/64
link fwt-fw ub 2001:db8:11::1/64 fwt-b ub0 2001:db8:11::2/64
umask 077
K=/tmp/fwt-wg6.$$; mkdir -p "$K"
for n in hub a b; do wg genkey >"$K/$n"; wg pubkey <"$K/$n" >"$K/$n.pub"; done
PA=$(cat "$K/a.pub"); PB=$(cat "$K/b.pub"); PH=$(cat "$K/hub.pub")
wgup() {
	ip -n "$1" link add wg0 type wireguard
	ip netns exec "$1" wg set wg0 listen-port "$3" private-key "$4"
	ip -n "$1" addr add "$2" dev wg0
	ip -n "$1" link set wg0 mtu 1420 up
}
wgup fwt-fw 2001:db8:20::1/64 51820 "$K/hub"
wgup fwt-a 2001:db8:20::2/64 51821 "$K/a"
wgup fwt-b 2001:db8:20::3/64 51822 "$K/b"
in_fw wg set wg0 peer "$PA" allowed-ips 2001:db8:20::2/128
in_fw wg set wg0 peer "$PB" allowed-ips 2001:db8:20::3/128
ip netns exec fwt-a wg set wg0 peer "$PH" allowed-ips 2001:db8:20::/64 endpoint '[2001:db8:10::1]:51820' persistent-keepalive 1
ip netns exec fwt-b wg set wg0 peer "$PH" allowed-ips 2001:db8:20::/64 endpoint '[2001:db8:11::1]:51820' persistent-keepalive 1
ep() { in_fw wg show wg0 endpoints | awk -v k="$1" '$1==k {print $2}'; }
routes6() { in_fw ip -6 route show table all | grep -v -E '^(fe80|ff00|local fe80|multicast|anycast)' | sort; }
ip netns exec fwt-a ping -6 -c 3 -i 0.2 -q 2001:db8:20::1 >/dev/null 2>&1 && pass "tunnel to a works, IPv6 in IPv6" || fail "tunnel to a doesn't work"
ip netns exec fwt-b ping -6 -c 3 -i 0.2 -q 2001:db8:20::1 >/dev/null 2>&1 && pass "tunnel to b works" || fail "tunnel to b doesn't work"
case "$(ep "$PB")" in '[2001:db8:11::2]:51822') pass "b's roamed endpoint reads back in brackets: $(ep "$PB")" ;; *) fail "b's endpoint is '$(ep "$PB")'" ;; esac
r_before=$(routes6); ep_b=$(ep "$PB")
ip netns exec fwt-b ping -6 -i 0.05 -c 80 2001:db8:20::1 >"$K/ping" 2>&1 &
PID=$!; sleep 1
in_fw wg set wg0 peer "$PA" allowed-ips 2001:db8:20::2/128,2001:db8:d::/48
in_fw wg set wg0 peer "$PA" endpoint '[2001:db8:10::2]:51821'
in_fw wg set wg0 peer "$PA" allowed-ips ::/0
wait "$PID"
l=$(loss_of "$K/ping"); echo "loss on b: ${l:-unknown}%"
[ "${l:-100}" = 0 ] && pass "no IPv6 lost on b while a changed" || fail "${l:-all}% lost on b"
[ "$(ep "$PB")" = "$ep_b" ] && pass "b's roamed endpoint is unchanged" || fail "b's endpoint changed"
[ "$(routes6)" = "$r_before" ] && pass "allowed addresses, even ::/0, changed no IPv6 route" || fail "the IPv6 routes changed"
in_fw ip -6 route show table all | grep -E '^default|2001:db8:d::' && fail "a route appeared from allowed addresses" || pass "no default or allowed-address route exists"
in_fw wg set wg0 peer "$PA" allowed-ips 2001:db8:20::2/128

echo "---- Overhead on an IPv6 underlay"
# With an underlay MTU of 1500, IPv6 outer costs 80 bytes, so 1420 fits and 1440 doesn't
ip netns exec fwt-a ping -6 -M do -s 1372 -c 2 -i 0.2 -W 1 -q 2001:db8:20::1 >/dev/null 2>&1 && pass "a full 1420-byte packet fits on a 1500 IPv6 underlay" || fail "1420 doesn't fit a 1500 IPv6 underlay"
ip -n fwt-a link set wg0 mtu 1440; in_fw ip link set wg0 mtu 1440
big() { ip netns exec fwt-a ping -6 -M do -s 1392 -c 3 -i 0.2 -W 1 -q 2001:db8:20::1 >/dev/null 2>&1; }
ip netns exec fwt-a sysctl -qw net.ipv6.conf.ua0.mtu=1500 2>/dev/null
if big; then echo "NOTE: 1440 worked here: the outer packet was fragmented by the sender, which hides the cost on a real path"
else pass "1440 doesn't get through on a 1500 IPv6 underlay, so 1420 is the right default"; fi
ip -n fwt-a link set wg0 mtu 1420; in_fw ip link set wg0 mtu 1420

echo "---- An MTU under 1280 removes IPv6 from an interface"
has6() { in_fw ip -6 addr show dev wg0 | grep -q '2001:db8:20::1'; }
has6 && pass "control: the interface has its IPv6 address" || fail "control: no address to start with"
in_fw ip link set wg0 mtu 1200
if has6; then echo "NOTE: the address stayed at MTU 1200"; else echo "FINDING: at MTU 1200 the kernel removed the IPv6 address, with no error"; fi
in_fw ip link set wg0 mtu 1420
if has6; then pass "raising the MTU brought the address back"; else echo "FINDING: raising the MTU again doesn't bring the address back, so the reconciler has to"; fi
rm -rf "$K"
cleanup

echo "======== PPPoE with IPv6: IPv6CP, router advertisement, prefix delegation ========"
D=/root/fwt-ppp6.$$; mkdir -p "$D"
PLUGIN=$(ls /usr/lib/pppd/*/pppoe.so | head -1)
modprobe -a pppoe pppox ppp_generic 2>/dev/null
newns6 fwt-client; newns6 fwt-isp
# Like a router: forwarding on, which is why accept_ra has to be 2
ip netns exec fwt-client sysctl -qw net.ipv6.conf.all.forwarding=1 net.ipv6.conf.default.accept_ra=2
ip link add c0 netns fwt-client type veth peer name s0 netns fwt-isp
ip -n fwt-client link set c0 mtu 1508 up
ip -n fwt-isp link set s0 mtu 1508 up
cat >"$D/chap-secrets" <<'EOF'
spikeuser * spikepass 198.51.100.50
EOF
cat >"$D/accel.conf" <<EOF
[modules]
log_file
pppoe
auth_pap
chap-secrets
ippool
ipv6pool
ipv6_nd
ipv6_dhcp

[core]
log-error=$D/server.log
thread-count=1

[ppp]
verbose=1
min-mtu=1280
mtu=1500
mru=1500
ipv4=allow
ipv6=allow

[pppoe]
verbose=1
ppp-max-payload=1500
interface=s0

[ipv6-pool]
2001:db8:100::/48,64
delegate=2001:db8:200::/48,56

[ipv6-dns]
2001:db8:ffff::53

[ipv6-nd]
AdvAutonomousFlag=1
verbose=1

[ipv6-dhcp]
verbose=1

[log]
log-file=$D/server.log
log-emerg=$D/server.log
level=3

[chap-secrets]
chap-secrets=$D/chap-secrets
gw-ip-address=198.51.100.1
EOF
ip netns exec fwt-isp accel-pppd -d -p "$D/server.pid" -c "$D/accel.conf" 2>>"$D/server.log"
sleep 0.5
client() { # extra pppd options
	ip netns exec fwt-client pppd plugin "$PLUGIN" nic-c0 user spikeuser password spikepass noauth nodetach nodefaultroute \
		mtu 1500 mru 1500 +ipv6 ipv6cp-accept-local $1 logfile "$D/client.log" debug >/dev/null 2>&1 &
	CL=$!
}
in_c() { ip netns exec fwt-client "$@"; }
wait6() { # scope pattern, seconds
	n=0; while [ "$n" -lt $(($2 * 10)) ]; do
		ip -n fwt-client -6 addr show dev ppp0 scope "$1" 2>/dev/null | grep -q inet6 && return 0
		sleep 0.1; n=$((n + 1))
	done; return 1
}
peer_ll() { ip -n fwt-client -6 -o addr show dev ppp0 scope link | grep -o 'peer fe80::[0-9a-f:]*' | cut -d' ' -f2; }
dual_checks() {
	if wait6 link 10; then pass "IPv6CP came up, with a link-local address on ppp0"; else fail "no IPv6CP"; tail -8 "$D/client.log" | cut -c1-110; return; fi
	if wait6 global 15; then pass "a router advertisement gave a global address: $(ip -n fwt-client -6 -o addr show dev ppp0 scope global | awk '{print $4}')"
	else fail "no global address from a router advertisement"; tail -6 "$D/server.log" | cut -c1-110; fi
	in_c ip -6 route show dev ppp0 | grep -q '^default' && pass "the advertisement gave a default route over link-local" || echo "NOTE: no default route from the advertisement, with nodefaultroute"
	pe=$(peer_ll); echo "peer link-local: $pe"
	in_c ping -6 -c 2 -i 0.2 -W 1 -q "$pe%ppp0" >/dev/null 2>&1 && pass "the concentrator answers on its link-local address" || fail "no answer from the peer's link-local"
}

client ""
dual_checks
pe=$(peer_ll)
in_c ping -6 -M do -s 1452 -c 2 -i 0.2 -W 1 -q "$pe%ppp0" >/dev/null 2>&1 && pass "a full 1500-byte IPv6 packet gets through on a 1508 parent" || fail "1500-byte IPv6 doesn't get through"
in_c ping -6 -M do -s 1453 -c 1 -W 1 -q "$pe%ppp0" >/dev/null 2>&1 && fail "1501 bytes got through, so the check above proves nothing" || pass "control: 1501 bytes is refused"

cat >"$D/dhcpcd.conf" <<EOF
ipv6only
noipv6rs
option rapid_commit
noipv4
duid
interface ppp0
  iaid 1
  ia_pd 1
EOF
ip netns exec fwt-client dhcpcd -f "$D/dhcpcd.conf" -B -d ppp0 >"$D/dhcpcd.log" 2>&1 &
DH=$!
n=0; prefix=
while [ "$n" -lt 150 ]; do
	prefix=$(grep -E 'adding|delegated prefix|received prefix|prefix ' "$D/dhcpcd.log" | grep -oE '2001:db8:200[0-9a-f:]*/[0-9]+' | head -1)
	[ -n "$prefix" ] && break
	sleep 0.1; n=$((n + 1))
done
kill "$DH" 2>/dev/null; wait "$DH" 2>/dev/null
if [ -n "$prefix" ]; then
	pass "DHCPv6 delegated $prefix over PPPoE"
else
	fail "no delegated prefix"; grep -v -i duid "$D/dhcpcd.log" | tail -8 | cut -c1-110
fi

echo "---- Reconnect restores IPv6"
kill "$CL" 2>/dev/null; wait "$CL" 2>/dev/null; sleep 0.5
client ""
dual_checks
kill "$CL" 2>/dev/null; wait "$CL" 2>/dev/null; sleep 0.5

echo "---- IPv6 only, with no IPv4 on the session"
: >"$D/client.log"
client "noip"
dual_checks
ip -n fwt-client -4 addr show dev ppp0 2>/dev/null | grep -q inet && fail "IPv4 was negotiated with noip" || pass "the session has no IPv4"
kill "$CL" 2>/dev/null; wait "$CL" 2>/dev/null
ip netns exec fwt-isp sh -c 'kill $(cat '"$D"'/server.pid) 2>/dev/null'
rm -rf "$D"
results

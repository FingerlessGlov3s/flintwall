#!/bin/sh
# Does changing one WireGuard peer, or the tunnel's MTU, leave everything else alone? Do allowed
# addresses stay out of the routing table? Is a roamed endpoint kept across unrelated changes?
#
#   a --wa-- hub --wb-- b        wg0 on hub has peers a and b, through veth "underlays"
#
# Uses "wg set", which sends the same netlink messages as the control plane's library.
# Run as root. See README.md.
. "$(dirname "$0")/lib.sh"
modprobe wireguard

for ns in fwt-fw fwt-a fwt-b; do newns "$ns"; done
link fwt-fw ua 10.10.0.1/24 fwt-a ua0 10.10.0.2/24
link fwt-fw ub 10.11.0.1/24 fwt-b ub0 10.11.0.2/24

umask 077
K=/tmp/fwt-wg.$$; mkdir -p "$K"
for n in hub a b; do wg genkey >"$K/$n"; wg pubkey <"$K/$n" >"$K/$n.pub"; done
PA=$(cat "$K/a.pub"); PB=$(cat "$K/b.pub"); PH=$(cat "$K/hub.pub")

wgup() { # ns addr port privkey
	ip -n "$1" link add wg0 type wireguard
	ip netns exec "$1" wg set wg0 listen-port "$3" private-key "$4"
	ip -n "$1" addr add "$2" dev wg0
	ip -n "$1" link set wg0 mtu 1420 up
}
wgup fwt-fw 10.20.0.1/24 51820 "$K/hub"
wgup fwt-a 10.20.0.2/24 51821 "$K/a"
wgup fwt-b 10.20.0.3/24 51822 "$K/b"
in_fw wg set wg0 peer "$PA" allowed-ips 10.20.0.2/32
in_fw wg set wg0 peer "$PB" allowed-ips 10.20.0.3/32
ip netns exec fwt-a wg set wg0 peer "$PH" allowed-ips 10.20.0.0/24 endpoint 10.10.0.1:51820 persistent-keepalive 1
ip netns exec fwt-b wg set wg0 peer "$PH" allowed-ips 10.20.0.0/24 endpoint 10.11.0.1:51820 persistent-keepalive 1

hs() { in_fw wg show wg0 latest-handshakes | awk -v k="$1" '$1==k {print $2}'; }
ep() { in_fw wg show wg0 endpoints | awk -v k="$1" '$1==k {print $2}'; }
idx() { in_fw cat /sys/class/net/wg0/ifindex; }

# Positive control: both tunnels really work
ip netns exec fwt-a ping -c 3 -i 0.2 -q 10.20.0.1 >/dev/null 2>&1 && pass "tunnel to a works" || fail "tunnel to a doesn't work"
ip netns exec fwt-b ping -c 3 -i 0.2 -q 10.20.0.1 >/dev/null 2>&1 && pass "tunnel to b works" || fail "tunnel to b doesn't work"
[ -n "$(ep "$PB")" ] && [ "$(ep "$PB")" != "(none)" ] && pass "b's endpoint was learned by roaming: $(ep "$PB")" || fail "b has no learned endpoint, so the roaming check means nothing"

# IPv6 link-local and multicast routes appear by themselves after an interface comes up, so
# compare everything except those, and show any difference so it can be judged
routes() { in_fw ip route show table all | grep -v -E '^(fe80|ff00|local fe80|multicast|anycast)' | sort; }
routes_before=$(routes)
hs_b=$(hs "$PB"); ep_b=$(ep "$PB"); ix=$(idx)

# Continuous traffic through b while a is changed
ip netns exec fwt-b ping -i 0.05 -c 120 10.20.0.1 >"$K/ping" 2>&1 &
P=$!
sleep 1

# Changes that all touch only peer a
in_fw wg set wg0 peer "$PA" allowed-ips 10.20.0.2/32,192.0.2.0/24
in_fw wg set wg0 peer "$PA" persistent-keepalive 25
in_fw wg set wg0 peer "$PA" endpoint 10.10.0.2:51821
in_fw wg set wg0 peer "$PA" remove
in_fw wg set wg0 peer "$PA" allowed-ips 10.20.0.2/32

# 0.0.0.0/0 as an allowed address, which must not touch routing
in_fw wg set wg0 peer "$PA" allowed-ips 0.0.0.0/0

# A live MTU change on the tunnel
in_fw ip link set wg0 mtu 1380
mtu=$(in_fw cat /sys/class/net/wg0/mtu)
[ "$mtu" = "1380" ] && pass "MTU changed live to 1380" || fail "MTU is $mtu"

wait "$P"
loss=$(awk -F', ' '/packet loss/ {print $3}' "$K/ping" | cut -d% -f1)
echo "loss on b during all changes: ${loss:-unknown}%"
[ "${loss:-100}" = "0" ] && pass "no packets lost on b" || fail "${loss:-all}% lost on b"

[ "$(idx)" = "$ix" ] && pass "tunnel interface wasn't recreated" || fail "ifindex changed"
[ "$(ep "$PB")" = "$ep_b" ] && pass "b's roamed endpoint is unchanged" || fail "b's endpoint changed"

# A handshake may legitimately renew on time, but none of these changes should force one
now_hs=$(hs "$PB")
[ "$now_hs" = "$hs_b" ] && pass "b's handshake wasn't reset" || echo "NOTE: b's handshake moved $hs_b -> $now_hs, check that it was the normal timer"

routes_after=$(routes)
if [ "$routes_before" = "$routes_after" ]; then
	pass "allowed addresses, even 0.0.0.0/0, changed no route"
else
	fail "the routing table changed:"
	echo "$routes_before" >"$K/rb"; echo "$routes_after" >"$K/ra"; diff "$K/rb" "$K/ra"
fi
in_fw ip route show table all | grep -E '^default|192\.0\.2\.0' && fail "a default or allowed-address route exists" || pass "no default or allowed-address route exists"
in_fw ip rule show | grep -qv -E 'local|main|default' && fail "an unexpected routing rule appeared" || pass "no routing rules appeared"

# Removing a peer leaves b working
ip netns exec fwt-b ping -c 2 -i 0.2 -q 10.20.0.1 >/dev/null 2>&1 && pass "b still works at the end" || fail "b stopped working"

rm -rf "$K"
results

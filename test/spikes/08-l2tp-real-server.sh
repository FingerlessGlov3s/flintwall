#!/bin/sh
# Real-server L2TP test with go-l2tp and pppd: login, MTU, MRU, MRRU, IPv6CP, DHCPv6 prefix
# delegation, traffic and a reconnect. Addresses are masked in the output, so results can be shared.
#
#   L2TP_SERVER=<ip> L2TP_USER=<user> L2TP_PASS=<pass> REACH4=<an IPv4 address beyond the server> sh 08-l2tp-real-server.sh
#
# Needs kl2tpd from go-l2tp (see README.md), ppp-daemon, ppp-l2tp, dhcpcd, tcpdump.
# Adds no default route. The login is only ever in a root-only file, removed on exit.
set -u
: "${L2TP_SERVER:?}" "${L2TP_USER:?}" "${L2TP_PASS:?}"
KL=${KL2TPD:-/root/go/bin/kl2tpd}
umask 077
D=/root/fwt-l2tp.$$; mkdir -p "$D"
FAILED=0
pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; FAILED=1; }
ms() { date +%s%3N; }
mask4() { sed -E 's/([0-9]+)\.[0-9]+\.[0-9]+\.[0-9]+/\1.x.x.x/g'; }
mask6() { sed -E 's/([0-9a-f]{1,4}):[0-9a-f:]+/\1:x:x/g'; }

[ -f /etc/ppp/options ] && cp /etc/ppp/options "$D/options.orig"
cleanup() {
	pkill -f "$D/kl.toml" 2>/dev/null
	[ -n "${DH:-}" ] && kill "$DH" 2>/dev/null
	sleep 1
	if [ -f "$D/options.orig" ]; then cp "$D/options.orig" /etc/ppp/options; else rm -f /etc/ppp/options; fi
	rm -rf "$D"
}
trap cleanup EXIT

modprobe -a l2tp_ppp l2tp_netlink l2tp_core pppox ppp_generic 2>/dev/null

cat >"$D/kl.toml" <<EOF
[tunnel.t1]
peer = "$L2TP_SERVER:1701"
version = "l2tpv2"
encap = "udp"
hello_timeout = 60000

[tunnel.t1.session.s1]
pseudowire = "ppp"
EOF

# kl2tpd starts pppd with its socket details, and the rest comes from /etc/ppp/options
ppp_options() { # extra options
	cat >/etc/ppp/options <<EOF
user $L2TP_USER
password $L2TP_PASS
noauth
nodefaultroute
noipdefault
+ipv6
ipv6cp-accept-local
mtu ${MTU:-1460}
mru ${MTU:-1460}
lcp-echo-interval 5
lcp-echo-failure 3
debug
logfile $D/ppp.log
${1:-}
EOF
	chmod 600 /etc/ppp/options
}
start() { : >"$D/ppp.log"; "$KL" -config "$D/kl.toml" -verbose >"$D/kl.log" 2>&1 & KP=$!; }
stop() { kill "$KP" 2>/dev/null; wait "$KP" 2>/dev/null; sleep 1; }
wait_up() {
	t0=$(ms); end=$(( $(date +%s) + $1 ))
	while [ "$(date +%s)" -lt "$end" ]; do
		ip -4 addr show ppp0 2>/dev/null | grep -q 'inet ' && { echo $(( $(ms) - t0 )); return 0; }
		sleep 0.05
	done
	return 1
}

echo "== Login and control channel =="
tcpdump -nn -i any -c 6 -s 0 -w "$D/l2tp.pcap" "udp port 1701" >/dev/null 2>&1 &
TD=$!
sleep 0.5
ppp_options
start
if t=$(wait_up 25); then pass "L2TP and PPP up in $t ms"; else
	fail "no session"; echo "-- kl2tpd --"; tail -n 12 "$D/kl.log" | mask4 | cut -c1-120; echo "-- pppd --"; tail -n 14 "$D/ppp.log" | grep -v -i -E 'password|user=' | mask4 | cut -c1-120; exit 1
fi
sleep 1; kill "$TD" 2>/dev/null; wait "$TD" 2>/dev/null

# tcpdump decodes the AVPs in the server's reply (SCCRP). The real product reads them in go-l2tp.
tcpdump -nn -vv -s 0 -r "$D/l2tp.pcap" 2>/dev/null | grep -a -E 'SCCRP' | head -1 >"$D/sccrp"
echo "server's identity from its SCCRP:"
for f in HOST_NAME VENDOR_NAME FIRM_VER ASSND_TUN_ID RECV_WIN_SIZE FRAMING_CAP BEARER_CAP; do
	printf '  %-14s %s
' "$f" "$(grep -a -o -E "$f\([^)]*\)" "$D/sccrp" | head -1 | sed -E 's/^[A-Z_]+\(//; s/\)$//')"
done
grep -a -q 'HOST_NAME(.' "$D/sccrp" && pass "the server's host name can be read, as the AC name equivalent" || fail "no host name in the server's reply"
grep -q 'CHAP authentication succeeded\|PAP authentication succeeded' "$D/ppp.log" && pass "password login worked: $(grep -a -o -E '(CHAP|PAP) authentication succeeded' "$D/ppp.log" | head -1)" || echo "NOTE: no auth success line in the log"

echo "== MTU and MRU =="
got=$(cat /sys/class/net/ppp0/mtu)
echo "requested ${MTU:-1460}, interface has $got"
grep -E 'rcvd \[LCP Conf(Ack|Req|Nak|Rej)' "$D/ppp.log" | head -3 | sed 's/magic 0x[0-9a-f]*/magic/' | cut -c1-110
[ "$got" = "${MTU:-1460}" ] && pass "MTU took effect" || echo "NOTE: MTU is $got, as negotiated with the server"

echo "== IPv4 traffic =="
# REACH4 is an address the server's network reaches, such as its own resolver; none is built in.
if [ -z "${REACH4:-}" ]; then
	echo "NOTE: REACH4 not set, so the IPv4 traffic check did not run"
else
	ip route add "$REACH4/32" dev ppp0 2>/dev/null
	if ping -I ppp0 -c 3 -W 2 -q "$REACH4" >/dev/null 2>&1; then pass "IPv4 traffic flows through the tunnel"; else fail "no IPv4 traffic through the tunnel"; fi
	ip route del "$REACH4/32" dev ppp0 2>/dev/null
fi

echo "== IPv6 =="
ll=$(ip -6 addr show dev ppp0 scope link 2>/dev/null | grep -c inet6)
[ "$ll" -gt 0 ] && pass "IPv6CP gave a link-local address" || fail "no IPv6 on the session"
grep -E 'IPV6CP' "$D/ppp.log" | tail -n 2 | sed -E 's/(<addr )[^>]*/\1x/' | cut -c1-90

cat >"$D/dhcpcd.conf" <<EOF
allowinterfaces ppp0
ipv6only
noipv6rs
noipv4ll
nohook resolv.conf
duid
interface ppp0
  ipv6rs
  iaid 1
  ia_pd 1/::/48 -
EOF
cat >"$D/hook" <<EOF
#!/bin/sh
echo "\$reason" >>"$D/reasons"
env | grep -E '^new_dhcp6_ia_pd|^new_dhcp6_name_servers|^new_dhcp6_server_id' >>"$D/pd.env"
EOF
chmod 700 "$D/hook"
dhcpcd -f "$D/dhcpcd.conf" -c "$D/hook" -B -d ppp0 >"$D/dhcpcd.log" 2>&1 &
DH=$!
end=$(( $(date +%s) + 25 )); prefix=""
while [ "$(date +%s)" -lt "$end" ]; do
	prefix=$(grep -h -E 'new_dhcp6_ia_pd[0-9]+_prefix[0-9]+=' "$D/pd.env" 2>/dev/null | head -1 | cut -d= -f2)
	[ -n "$prefix" ] && break
	sleep 0.2
done
plen=$(grep -h -E 'new_dhcp6_ia_pd[0-9]+_prefix[0-9]+_length=' "$D/pd.env" 2>/dev/null | head -1 | cut -d= -f2)
if [ -n "$prefix" ]; then pass "DHCPv6 delegated a /$plen, reasons: $(tr '\n' ' ' <"$D/reasons")"; else
	fail "no prefix delegated"; grep -v -i duid "$D/dhcpcd.log" | tail -n 10 | mask6 | cut -c1-110
fi

if [ -n "$prefix" ]; then
	# Use an address from the delegated prefix, to prove it's really routed to this session
	host=$(echo "$prefix" | sed 's/::$/::1/')
	ip -6 addr add "$host/128" dev lo 2>/dev/null
	ip -6 route add 2606:4700:4700::1111/128 dev ppp0 2>/dev/null
	if ping -6 -I "$host" -c 3 -W 2 -q 2606:4700:4700::1111 >/dev/null 2>&1; then
		pass "IPv6 traffic works from an address in the delegated prefix"
	else
		fail "no IPv6 traffic from the delegated prefix"
	fi
	ip -6 route del 2606:4700:4700::1111/128 dev ppp0 2>/dev/null
	ip -6 addr del "$host/128" dev lo 2>/dev/null
fi
kill "$DH" 2>/dev/null; wait "$DH" 2>/dev/null; DH=""

echo "== Reconnect =="
stop
start
if t=$(wait_up 25); then pass "back up in $t ms after a clean stop"; else fail "no session after reconnect"; tail -n 8 "$D/kl.log" | mask4 | cut -c1-110; fi

echo "== MRRU =="
stop
ppp_options "multilink
mrru 1600"
start
if t=$(wait_up 25); then
	grep -E '(sent|rcvd) \[LCP Conf.*mrru' "$D/ppp.log" | head -3 | sed -E 's/magic 0x[0-9a-f]*/magic/; s/<endpoint[^>]*>/<endpoint>/' | cut -c1-110
	if grep -qE 'rcvd \[LCP ConfRej.*mrru' "$D/ppp.log"; then echo "RESULT: the server refused MRRU, and the session came up without it"
	elif grep -qE 'rcvd \[LCP ConfAck.*mrru' "$D/ppp.log"; then echo "RESULT: the server accepted MRRU"
	else echo "RESULT: unclear, see above"; fi
	pass "session comes up with MRRU set. Interface MTU $(cat /sys/class/net/ppp0/mtu)"
else fail "no session with MRRU set"; fi
stop

[ "$FAILED" -eq 0 ] && echo "RESULT: all passed" || echo "RESULT: FAILED"
exit "$FAILED"

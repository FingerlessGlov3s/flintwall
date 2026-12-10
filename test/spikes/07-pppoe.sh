#!/bin/sh
# Can status fields be read, how fast is a reconnect, and does a 1508 parent give PPP MTU 1500?
#
#   client (pppd) --c0-- isp (accel-ppp, a real concentrator)
#
# Run as root. See README.md. Needs ppp-daemon, ppp-pppoe and accel-ppp (community).
. "$(dirname "$0")/lib.sh"
umask 077
AC=test-concentrator
# Not under /tmp: pppd refuses to run a hook from a world-writable directory
D=/root/fwt-ppp.$$; mkdir -p "$D"
PLUGIN=$(ls /usr/lib/pppd/*/pppoe.so | head -1)
modprobe -a pppoe pppox ppp_generic ppp_async ppp_synctty 2>/dev/null

for ns in fwt-client fwt-isp; do newns "$ns"; done
link fwt-client c0 192.0.2.1/30 fwt-isp s0 192.0.2.2/30
ip -n fwt-client addr flush dev c0
ip -n fwt-isp addr flush dev s0
ip -n fwt-client link set c0 mtu 1508
ip -n fwt-isp link set s0 mtu 1508
SRV_MAC=$(ip netns exec fwt-isp cat /sys/class/net/s0/address)

# accel-ppp is a real concentrator, and honours PPP-Max-Payload. The login is a dummy, in the VM only.
cat >"$D/chap-secrets" <<EOF
spikeuser * spikepass 198.51.100.50
EOF
cat >"$D/accel.conf" <<EOF
[modules]
log_file
pppoe
auth_pap
chap-secrets
ippool

[core]
log-error=$D/server.log
thread-count=1

[ppp]
verbose=1
min-mtu=1280
mtu=1500
mru=1500
lcp-echo-interval=1
lcp-echo-failure=3

[pppoe]
verbose=1
ac-name=$AC
ppp-max-payload=1500
interface=s0

[log]
log-file=$D/server.log
log-emerg=$D/server.log
level=3

[chap-secrets]
chap-secrets=$D/chap-secrets
gw-ip-address=198.51.100.1
EOF

start_server() {
	ip netns exec fwt-isp accel-pppd -d -p "$D/server.pid" -c "$D/accel.conf" 2>>"$D/server.log"
	sleep 0.5
}

# The hook records what pppd exports to it
cat >"$D/up" <<EOF
#!/bin/sh
{ date +%s%3N; env; } >"$D/env.\$\$"
mv "$D/env.\$\$" "$D/env"
EOF
chmod 700 "$D/up"

# Foreground client. The real product supervises it and restarts it after a delay
client_opts="plugin $PLUGIN nic-c0 user spikeuser password spikepass noauth nodetach nodefaultroute
 mtu 1500 mru 1500 lcp-echo-interval 1 lcp-echo-failure 3 lcp-restart 1 lcp-max-terminate 1 ip-up-script $D/up logfile $D/client.log debug"
start_client() { ip netns exec fwt-client pppd $client_opts ${1:-} >/dev/null 2>&1 & CL=$!; }

ms() { date +%s%3N; }
wait_up() { # seconds, prints ms until ppp0 has an address
	t0=$(ms); end=$(( $(date +%s) + $1 ))
	while [ "$(date +%s)" -lt "$end" ]; do
		if ip -n fwt-client -4 addr show ppp0 2>/dev/null | grep -q inet; then echo $(( $(ms) - t0 )); return 0; fi
		sleep 0.05
	done
	return 1
}

start_server
rm -f "$D/env"
start_client
if t=$(wait_up 20); then pass "session up in $t ms"; else fail "no session"; tail -n 12 "$D/client.log" | cut -c1-110; echo "-- server --"; tail -n 14 "$D/server.log" | cut -c1-110; results; fi
sleep 1
grep -E 'Script|ip-up|up started|finished' "$D/client.log" | head -4 | cut -c1-120

echo "== Status fields =="
[ -f "$D/env" ] && envok=1 || envok=0
acname=$(grep '^ACNAME=' "$D/env" 2>/dev/null | cut -d= -f2-)
macrem=$(grep '^MACREMOTE=' "$D/env" 2>/dev/null | cut -d= -f2-)
echo "hook: ACNAME=$acname MACREMOTE=$macrem"
echo "server's real MAC: $SRV_MAC"
[ "$acname" = "$AC" ] && pass "AC name read from the hook" || fail "AC name was '$acname', expected $AC"
[ "$(echo "$macrem" | tr A-Z a-z)" = "$SRV_MAC" ] && pass "AC MAC read from the hook" || fail "AC MAC was '$macrem', expected $SRV_MAC"
sess=$(ip netns exec fwt-client cat /proc/net/pppoe | awk 'NR>1 {print $1; exit}')
pmac=$(ip netns exec fwt-client cat /proc/net/pppoe | awk 'NR>1 {print $2; exit}')
echo "/proc/net/pppoe: session id=$sess mac=$pmac"
[ -n "$sess" ] && pass "session id read from /proc/net/pppoe" || fail "no session in /proc/net/pppoe"
[ "$(echo "$pmac" | tr A-Z a-z)" = "$SRV_MAC" ] && pass "AC MAC agrees with /proc/net/pppoe" || fail "AC MAC disagrees"
for v in IPLOCAL IPREMOTE IFNAME DNS1 PEERNAME LINKNAME; do printf '  %s=%s\n' "$v" "$(grep "^$v=" "$D/env" | cut -d= -f2-)"; done

echo "== MTU on a 1508 parent =="
mtu=$(ip netns exec fwt-client cat /sys/class/net/ppp0/mtu)
echo "parent 1508, requested 1500, got $mtu"
grep -i -E 'max-payload|Max-Payload|PPP-Max' "$D/client.log" | head -3 | cut -c1-110
if [ "$mtu" = "1500" ]; then pass "PPP MTU is 1500"
else fail "PPP MTU is $mtu on a 1508 parent"; fi

echo "== Reconnect: far end dies silently =="
ip netns exec fwt-isp sh -c 'kill -9 $(cat '"$D"'/server.pid) 2>/dev/null'
t0=$(ms); wait "$CL"; rc=$?; det=$(( $(ms) - t0 ))
echo "client noticed after $det ms, pppd exit code $rc"
grep -E 'No response|echo-req|Terminat|hangup|Serial link|Connection terminated' "$D/client.log" | tail -2 | cut -c1-110
[ "$det" -lt 6000 ] && pass "dead session detected in $det ms, from a 3 s echo limit" || fail "detection took $det ms"
start_server
t0=$(ms); start_client
if t=$(wait_up 20); then pass "new session up $t ms after redialling"; else fail "no new session"; fi

echo "== Reconnect: link goes down =="
t0=$(ms)
ip -n fwt-client link set c0 down
wait "$CL"; rc=$?; det=$(( $(ms) - t0 ))
echo "client noticed after $det ms, exit code $rc"
tail -40 "$D/client.log" | grep -E 'hangup|Connection terminated|Link|terminated' | tail -2 | cut -c1-110
[ "$det" -lt 1000 ] && pass "link loss noticed in $det ms, with no echo timeout" || echo "NOTE: link loss took $det ms to notice"
ip -n fwt-client link set c0 mtu 1508 up
start_client
if t=$(wait_up 20); then pass "session back $t ms after the link returned"; else fail "no session after link returned"; fi

echo "== MRRU =="
kill "$CL" 2>/dev/null; wait "$CL" 2>/dev/null
: >"$D/client.log"
start_client "multilink mrru 1600"
if t=$(wait_up 15); then
	grep -i -E 'mrru|multilink' "$D/client.log" | head -4 | cut -c1-110
	pass "pppd accepts MRRU, and the session comes up"
else fail "session doesn't come up with MRRU set"; tail -8 "$D/client.log" | cut -c1-110; fi
kill "$CL" 2>/dev/null; wait "$CL" 2>/dev/null

ip netns exec fwt-isp sh -c 'kill $(cat '"$D"'/server.pid) 2>/dev/null'
rm -rf "$D"
results

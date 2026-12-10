#!/usr/bin/env bash
# Scaling round 2, part C (docs/design/scaling.md, sections 12 on): the WireGuard, PPPoE
# and L2TP paths. Run from the dev machine like run.sh, after `run.sh setup`, with the same
# environment; SERVER is the path's far end: the server VM as a WireGuard peer (wgpeer.sh), or the
# test ISP VM (ispd.sh, test/lab/make-isp-vm.sh) for PPPoE and L2TP. PATHKIND says which:
#   PATHKIND=wg|pppoe|l2tp|ipoe CLIENT=... ROUTER=... SERVER=... OUT=<dir> bash scale2c.sh <command>...
# Commands:
#   farup [args]           the far end up: wgpeer.sh up (and the router's key and peer, as
#                          conf/wgpeer.flint on the router), or ispd.sh up <PATHKIND> [args]
#   fardown                and down again
#   pmtu <case>            configure <case> (with pmtu), then for each of FARMTUS (1500 1400) as the
#                          far end's next hop (farhop.sh), pmtu.py transfers each way, both families,
#                          to a host past it that says MSS 1460; then the same with ICMP "too big"
#                          dropped in the router's forward path, the control, which must stall a
#                          transfer that needs the far end's "too big"
#   wandef <case>          the WAN defaults on the path's WAN: a fast open/close flood from one far
#                          address at the router's own SSH (the rate), then 1,100 held connections
#                          from it through a forward (the count), each with another far address's
#                          connection as the positive control; both families
#   fwd <case> <n>         every forward of <case> (fwd<n> or pmap<n>) from the far side, fwdcheck.py
#   shaper <case> <secs>   configure <case>, iperf3 out through the path, one stream each family, the
#                          shaper's counters and conntrack's offload marks
#   bypass <secs>          on the case configured last: eth2 added to the flowtable by hand (what
#                          E-FW-13 refuses), then iperf3 again: the bypass the rule is there for
#   ctfull <case> <n>      configure <case> (a small max-entries), fill it with n held connections a
#                          family from the many clients through the path, then: the router's own
#                          ping through the path, the tunnel or session restarted while full, and
#                          after the fill is closed
# The case's BASE is base-<PATHKIND> unless set; WANIF and WANKIND follow PATHKIND.
set -u
: "${CLIENT:?}" "${ROUTER:?}" "${SERVER:?}" "${OUT:?a directory outside the repo}" "${PATHKIND:?wg, pppoe, l2tp or ipoe}"
SSH=${SSH:-ssh}
HERE=$(cd "$(dirname "$0")" && pwd)
export MSYS_NO_PATHCONV=1
mkdir -p "$OUT"
x() { local h=$1; shift; timeout "${XT:-900}" "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$h" "$@"; }
c() { x "$CLIENT" "$@"; }
r() { x "$ROUTER" "$@"; }
s() { x "$SERVER" "$@"; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT/scale2c.log"; }
field() { printf '%s\n' "$1" | tr ' ' '\n' | awk -F= -v k="$2" '$1 == k {print $2}'; }
ctr() { r "for n in $*; do printf '%s=%s ' \$n \$(nft list counter inet flintwall \$n 2>/dev/null | awk '/packets/ {print \$2}'); done; echo"; }
case "$PATHKIND" in
wg) export WANIF=${WANIF:-wg0} WANKIND=${WANKIND:-wireguard} BASE=${BASE:-base-wg wgpeer} ;;
pppoe) export WANIF=${WANIF:-ppp0} WANKIND=${WANKIND:-pppoe-client} BASE=${BASE:-base-pppoe} ;;
l2tp) export WANIF=${WANIF:-l2tp0} WANKIND=${WANKIND:-l2tp-client} BASE=${BASE:-base-l2tp} ;;
ipoe) export WANIF=${WANIF:-eth2} WANKIND=${WANKIND:-ethernet} BASE=${BASE:-base-ipoe} ;;
esac
[ "$PATHKIND" = ipoe ] || export WAIT_WAN=${WAIT_WAN:-$WANIF}
# The router's WAN addresses, once it's up
wan4() { r "ip -4 -o addr show dev $WANIF | awk '{print \$4}' | cut -d/ -f1 | head -1"; }
wan6() { r "ip -6 -o addr show dev $WANIF scope global | awk '{print \$4}' | cut -d/ -f1 | head -1"; }
# configure: run.sh's, and stops when the router didn't take the case
configure() {
	# Only what this configure wrote is read: the log's lines from here on
	local from out
	from=$(($(wc -l <"$OUT/scale2c.log" 2>/dev/null || echo 0) + 1))
	bash "$HERE/run.sh" configure "$1" >>"$OUT/scale2c.log" 2>&1
	out=$(tail -n "+$from" "$OUT/scale2c.log")
	if printf '%s\n' "$out" | grep -q 'COMMIT FAILED' || ! printf '%s\n' "$out" | grep -q '^ready: core'; then
		log "configure $1 FAILED, nothing measured: $(printf '%s\n' "$out" | grep -A8 'COMMIT FAILED' | tr '\n' ' ' | cut -c1-600)"
		return 1
	fi
	log "configured $1: $(printf '%s\n' "$out" | grep -E '^(ready|wan |commit-seconds)' | tr '\n' ' ')"
}

farup() {
	if [ "$PATHKIND" = wg ]; then
		local key rkey rpub
		key=$(s "sh /root/tp/wgpeer.sh up ${1:-}" | sed -n 's/^server-key=//p')
		[ -n "$key" ] || { log "farup: the WireGuard peer didn't come up"; return 1; }
		# The router's key, made on the router for this session only and kept in its own conf/
		r "umask 077; wg genkey >/root/tp/wg-router.key 2>/dev/null || python3 -c 'import os,base64; k=bytearray(os.urandom(32)); k[0]&=248; k[31]=(k[31]&127)|64; print(base64.b64encode(bytes(k)).decode())' >/root/tp/wg-router.key"
		rpub=$(r 'cat /root/tp/wg-router.key' | s 'wg pubkey')
		r "printf '/interface/wireguard set where name=wg0 private-key=%s mtu=${1:-1420}\n/interface/wireguard/peer add interface=wg0 public-key=%s endpoint-address=198.51.100.130 endpoint-port=51820 allowed-address=0.0.0.0/0,::/0 persistent-keepalive=25\n' \"\$(cat /root/tp/wg-router.key)\" '$key' >/root/tp/conf/wgpeer.flint"
		s "sh /root/tp/wgpeer.sh peer '$rpub'" | tee -a "$OUT/scale2c.log"
		log "farup wg: server key and router key exchanged, mtu ${1:-1420}"
	else
		s "sh /root/tp/ispd.sh up $PATHKIND $*" | tee -a "$OUT/scale2c.log"
	fi
}

fardown() {
	s "sh /root/tp/farhop.sh off" >/dev/null 2>&1
	if [ "$PATHKIND" = wg ]; then s 'sh /root/tp/wgpeer.sh down'; r 'rm -f /root/tp/wg-router.key /root/tp/conf/wgpeer.flint'
	else s 'sh /root/tp/ispd.sh down'; fi | tee -a "$OUT/scale2c.log"
}

# pmtu <case>
pmtu() {
	configure "$1" || return 1
	local hop ctl fam t op res
	for hop in ${FARMTUS:-1500 1400}; do
		s "sh /root/tp/farhop.sh $hop" | tee -a "$OUT/scale2c.log"
		for ctl in off on; do
			if [ "$ctl" = on ]; then
				# The control: a table of its own drops ICMP "too big" in the forward path, from past the
				# WAN to the client (the router's own, for its WAN's MTU, it sends itself, so they pass)
				r 'nft -f - <<EOF
table inet pmtuctl {
	chain toobig {
		type filter hook forward priority -300; policy accept;
		icmp type destination-unreachable icmp code frag-needed counter drop
		icmpv6 type packet-too-big counter drop
	}
}
EOF
echo control on'
			fi
			for fam in 4 6; do
				t=$([ "$fam" = 4 ] && echo 198.51.100.6 || echo 2001:db8:b:2::2)
				for op in PUT GET; do
					# Each transfer starts with nothing cached on the client or past the far end: IPv4 keeps
					# what it learned on the route, so the route is made again
					c "ip route del 198.51.100.0/24; ip route add 198.51.100.0/24 via 192.0.2.1 dev eth1; ip -6 route flush cache >/dev/null 2>&1; true"
					s 'sh /root/tp/farhop.sh flush' >/dev/null
					res=$(c "python3 /root/tp/pmtu.py run $t 7400 $op ${PMTU_BYTES:-20000000} ${PMTU_SECS:-20}")
					log "pmtu $1 farhop=$hop control=$ctl IPv$fam $op: $res | the client's route: $(c "ip route get $t 2>/dev/null | grep -o 'mtu [0-9]*' | head -1")"
				done
			done
			if [ "$ctl" = on ]; then
				log "pmtu $1 farhop=$hop control dropped: $(r 'nft list table inet pmtuctl | grep -o "packets [0-9]*" | tr "\n" " "; nft delete table inet pmtuctl')"
			fi
		done
	done
	s 'sh /root/tp/farhop.sh off' >/dev/null
}

# wandef <case>: the case needs selfssh and fwd1 (a forward of TCP 20000 to 30000 on the many clients)
wandef() {
	configure "$1" || return 1
	c 'cd /root/tp; [ -f hold-serve-30000.pid ] && kill "$(cat hold-serve-30000.pid)" 2>/dev/null; sysctl -qw net.core.somaxconn=65535; setsid ./hold serve 30000 >hold-serve-30000.log 2>&1 </dev/null & echo $! >hold-serve-30000.pid'
	s 'sysctl -qw net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="1024 65535"; true'
	local fam w src other res a b
	local RC="p_WAN.self.source-connection-rate p_WAN.self.source-connection-limit p_WAN.LAN.source-connection-rate p_WAN.LAN.source-connection-limit"
	for fam in 4 6; do
		# Two far addresses, each its own source to the limits (an IPv6 /64 each): A floods and is the
		# count's positive control, B is the rate's positive control and holds (hold.c binds its
		# source with the low bit set, so B is the one it can be)
		if [ "$fam" = 4 ]; then w=$(wan4) src=198.51.100.2 other=198.51.100.3; else w=$(wan6) src=2001:db8:b::2 other=2001:db8:b:1::3; fi
		# The rate: 200 a second for 20 s from one address at the router's SSH, closed with FIN
		a=$(ctr $RC)
		s "setsid python3 /root/tp/occ.py probe $other $w 22 24 >/root/tp/wandef-probe.txt 2>&1 </dev/null &"
		res=$(s "ulimit -n 65536; python3 /root/tp/occ.py flood $src $w 22 200 20" | tail -1)
		sleep 5
		b=$(ctr $RC)
		log "wandef $1 IPv$fam rate: one address 200/s for 20 s at $w:22: $res | another address, 1 a second: $(s 'grep -c "probe ok" /root/tp/wandef-probe.txt') ok, $(s 'grep -c "probe fail" /root/tp/wandef-probe.txt') failed | before $a | after $b"
		# The count: 1,100 held connections from one address through the forward, 50 a second (inside
		# the rate after its burst), then another address's connection
		a=$(ctr $RC)
		s "cd /root/tp; ulimit -n 65536; setsid ./hold dial $fam $other 0 $w 20000 1100 50 10 0 >hold-wandef.log 2>&1 </dev/null & echo \$! >hold-wandef.pid"
		sleep 45
		res=$(s 'tail -1 /root/tp/hold-wandef.log')
		local pos
		pos=$(s "python3 /root/tp/occ.py probe $src $w 20000 3 2>&1 | grep -c 'probe ok'")
		b=$(ctr $RC)
		log "wandef $1 IPv$fam count: 1,100 held from one address through the forward: $res | another address through it: $pos of 3 ok | before $a | after $b | router's table $(r 'conntrack -C')"
		s 'kill "$(cat /root/tp/hold-wandef.pid)" 2>/dev/null; rm -f /root/tp/hold-wandef.pid'
		sleep 3
	done
	c 'kill "$(cat /root/tp/hold-serve-30000.pid)" 2>/dev/null; rm -f /root/tp/hold-serve-30000.pid'
}

# fwd <case> <n>
fwd() {
	configure "$1" || return 1
	c "cd /root/tp; [ -f fwd-listen.pid ] && kill \"\$(cat fwd-listen.pid)\" 2>/dev/null; setsid python3 fwdcheck.py listen 30000 $2 >fwd-listen.log 2>&1 </dev/null & echo \$! >fwd-listen.pid"
	sleep 2
	log "fwd $1 IPv4: $(s "python3 /root/tp/fwdcheck.py check 4 $(wan4) $2" | tail -1)"
	log "fwd $1 IPv6: $(s "python3 /root/tp/fwdcheck.py check 6 $(wan6) $2" | tail -1)"
	c 'kill "$(cat /root/tp/fwd-listen.pid)" 2>/dev/null; rm -f /root/tp/fwd-listen.pid'
}

# shaped <label> <secs>: iperf3 out through the path, each family, with the shaper's and offload's view
shaped() {
	local fam t out mbps
	for fam in 4 6; do
		t=$([ "$fam" = 4 ] && echo 198.51.100.2 || echo 2001:db8:b::2)
		r "sh /root/tp/sample.sh 3 $(($2 - 5)) 5201 $fam" >"$OUT/.sample" 2>&1 &
		out=$(c "iperf3 -c $t -P ${STREAMS:-4} -t $2 -f m" 2>&1)
		wait
		mbps=$(printf '%s\n' "$out" | awk '/SUM/ && /receiver/ {print $6}')
		[ -n "$mbps" ] || mbps=$(printf '%s\n' "$out" | awk '/receiver/ {print $7}' | tail -1)
		log "shaper $1 IPv$fam: ${mbps:-?} Mb/s | router $(cat "$OUT/.sample") | qdisc $(r "tc -s qdisc show dev $WANIF | grep -E '^qdisc|Sent' | head -2 | tr -s ' ' | tr '\n' ' '") | eth2 $(r "tc qdisc show dev eth2 | head -1")"
	done
}

shaper() {
	configure "$1" || return 1
	log "shaper $1: commit said: $(r "grep -E 'N-QOS|E-FW-13|W-QOS' /root/tp/commit.out | tr '\n' ' '") | flowtable devices: $(r "nft list flowtables 2>/dev/null | grep -o 'devices = {[^}]*}'")"
	shaped "$1" "$2"
}

bypass() {
	local ft
	ft=$(r "nft list flowtables | awk '/flowtable/ {print \$2, \$3}' | head -1")
	r "nft add flowtable $ft '{ devices = { eth1, eth2 } ; }' && nft list flowtables | grep -o 'devices = {[^}]*}'" | tee -a "$OUT/scale2c.log"
	shaped "bypass-by-hand" "$1"
}

# ctfull <case> <n>: nothing is asked of the router over SSH while the table is full (a new session
# needs an entry too): tunmon.sh, started before, writes a line every 2 s, read after the drain
ctfull() {
	configure "$1" || return 1
	s 'cd /root/tp; sysctl -qw net.core.somaxconn=65535 net.ipv4.tcp_max_syn_backlog=65535; [ -f hold-serve.pid ] && kill -0 "$(cat hold-serve.pid)" 2>/dev/null || { setsid ./hold serve 5301 >hold-serve.log 2>&1 </dev/null & echo $! >hold-serve.pid; }'
	local n=$2 fam fill=${FILLSECS:-40} redial=${REDIALSECS:-60} drain=${DRAINSECS:-150}
	r "setsid sh /root/tp/tunmon.sh $WANIF $((fill + redial + drain + 20)) >/dev/null 2>&1 </dev/null &"
	sleep 6
	log "ctfull $1: before the fill: table $(r 'conntrack -C') of $(r 'cat /proc/sys/net/netfilter/nf_conntrack_max')"
	for fam in 4 6; do
		c "cd /root/tp; ulimit -n 1048576; setsid ./hold dial $fam $([ $fam = 4 ] && echo '203.0.113.1 8' || echo '2001:db8:c::1 16') $([ $fam = 4 ] && echo 198.51.100.2 || echo 2001:db8:b::2) 5301 $n 2000 10 0 >hold-full$fam.log 2>&1 </dev/null & echo \$! >hold-full$fam.pid"
	done
	sleep "$fill"
	log "ctfull $1: full, $(date +%T): held $(c 'tail -1 /root/tp/hold-full4.log; tail -1 /root/tp/hold-full6.log' | tr '\n' ' ')"
	# The tunnel or session ended from the far side, while the table is full
	if [ "$PATHKIND" = wg ]; then
		s 'sh /root/tp/wgpeer.sh bounce >/dev/null; date +%T'
	else
		s 'accel-cmd terminate all >/dev/null 2>&1; date +%T'
	fi | sed 's/^/far end ended it at /' | tee -a "$OUT/scale2c.log"
	sleep "$redial"
	log "ctfull $1: still full, $(date +%T): held $(c 'tail -1 /root/tp/hold-full4.log; tail -1 /root/tp/hold-full6.log' | tr '\n' ' ') | far end: $(s 'sh /root/tp/ispd.sh sessions 2>/dev/null | head -2; wg show wg0 latest-handshakes 2>/dev/null | cut -f2' | tr '\n' ' ')"
	c 'for f in 4 6; do kill "$(cat /root/tp/hold-full$f.pid)" 2>/dev/null; rm -f /root/tp/hold-full$f.pid; done'
	log "ctfull $1: fill closed at $(date +%T)"
	sleep "$drain"
	r 'cat /root/tp/tunmon.log' >"$OUT/tunmon-$PATHKIND-$1.log"
	log "ctfull $1: the router's view every 2 s (tunmon-$PATHKIND-$1.log), first and last of each state: $(awk '{k = $3 " " $4 " " $5 " " $6; sub(/ct=[0-9]+ /, "", k); if (k != last) { if (prev != "") printf "%s .. ", prev; printf "%s %s | ", $1, $0; last = k } prev = $1 " " $2 } END { printf "%s", prev }' "$OUT/tunmon-$PATHKIND-$1.log" | cut -c1-1500)"
	log "ctfull $1: after the drain: $(r "sh /root/tp/router.sh waitwan $WANIF | cut -c1-200")"
}

while [ $# -gt 0 ]; do
	case "$1" in
	farup) shift; farup "$@"; break ;;
	fardown) fardown ;;
	pmtu) pmtu "$2"; shift ;;
	wandef) wandef "$2"; shift ;;
	fwd) fwd "$2" "$3"; shift 2 ;;
	shaper) shaper "$2" "$3"; shift 2 ;;
	bypass) bypass "$2"; shift ;;
	ctfull) ctfull "$2" "$3"; shift 2 ;;
	*) echo "unknown command $1"; exit 2 ;;
	esac
	shift
done

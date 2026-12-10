#!/usr/bin/env bash
# Scaling round 2, part B (docs/design/scaling.md, sections 6 on): the per-source rate's
# measurements (A-835), and the rest of the round. Run from the dev machine like run.sh, after
# `run.sh setup` (and with occ.py, frag.py and dnsload copied: `scale2b.sh setup`), with the same
# environment:
#   CLIENT=root@<client> ROUTER=root@<router> SERVER=root@<server> OUT=<dir> bash scale2b.sh <command>...
# Commands:
#   setup                      copy occ.py, frag.py and dnsload (DNSLOAD, a linux/amd64 build), rebuild
#                              flood with ICMP
#   ratelegit <case>           configure <case>, then from one address a family: a page of 100 objects
#                              without keep-alive 6 and 100 at a time, a NAT'd office's 30 pages one
#                              every 2 s and every 4 s, and 500 at once; what each opened, and what the router's rate
#                              and count refused (occ.py, whole connections closed with FIN)
#   rateflood <case> <rate> <seconds>
#                              configure <case>, then one address a family opening and closing <rate>
#                              connections a second: conntrack's entries every 5 s, the refusals
#   refusecost <case> <port> <hold> <rates>
#                              configure <case>; with <hold> > 0, that many held connections from one
#                              address first (to sit at a count's limit); then SYNs from that address
#                              to <port> at each of <rates> a second: the router's CPU a refused SYN
#   selfflood <case> <kind> <spoof> <rate> <seconds>
#                              configure <case>, then from the server (the WAN side) <kind> (syn, udp or
#                              icmp) at the router's own WAN address, from one address (spoof 0) or many,
#                              while the client opens a TCP connection to the router's management SSH
#                              and to its WAN SSH from another address every second and pings it
#   frag <case> <count>        configure <case> (which needs fragok), then every frag.py case <count>
#                              times: what reached the server's ports, against what should
#   fragcost <case> <pps> <seconds> <case>...
#                              frag.py blast of each case: the router's CPU a packet
#   dnsburst <case> <target> <rate> <seconds> <workers>
#                              DNS queries from the client, each from a new source port (dnsload
#                              -fresh), to <target>: "through" is the server's unbound across the
#                              router, "box" the router's own resolver; conntrack and the connection log
#   longlived <case> <n> <minutes>
#                              n held connections a family that echo every 10 s, n that echo every 600 s
#                              (idle past a short tcp-established-timeout), sampled every 30 s
set -u
: "${CLIENT:?}" "${ROUTER:?}" "${SERVER:?}" "${OUT:?a directory outside the repo}"
SSH=${SSH:-ssh}
HERE=$(cd "$(dirname "$0")" && pwd)
export MSYS_NO_PATHCONV=1
mkdir -p "$OUT"
SRV4=198.51.100.2 SRV6=2001:db8:b::2 RTRW4=198.51.100.1 RTRW6=2001:db8:b::1 RTRL4=192.0.2.1 RTRL6=2001:db8:a::1
x() { local h=$1; shift; timeout "${XT:-900}" "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$h" "$@"; }
c() { x "$CLIENT" "$@"; }
r() { x "$ROUTER" "$@"; }
s() { x "$SERVER" "$@"; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT/scale2b.log"; }
# ctr <name>...: the packets of the router's named counters, name=value each
ctr() { r "for n in $*; do printf '%s=%s ' \$n \$(nft list counter inet flintwall \$n 2>/dev/null | awk '/packets/ {print \$2}'); done; echo"; }
# configure <case>: run.sh's; fails, and says so, when the router didn't take the case (a commit
# refused for a warning not acknowledged leaves the router on its bootstrap table, which measures
# nothing of the case). ACK in the environment adds to what's acknowledged.
configure() {
	bash "$HERE/run.sh" configure "$1" >>"$OUT/scale2b.log" 2>&1
	if tail -40 "$OUT/scale2b.log" | grep -q 'COMMIT FAILED' || ! tail -3 "$OUT/scale2b.log" | grep -q '^ready: core'; then
		log "configure $1 FAILED, nothing measured"
		return 1
	fi
	tail -3 "$OUT/scale2b.log" | grep '^ready' | tail -1
}
field() { printf '%s\n' "$1" | tr ' ' '\n' | awk -F= -v k="$2" '$1 == k {print $2}'; }
# The server's echo holders on 5301 to 5304, for whole connections
serve() {
	s 'cd /root/tp; sysctl -qw net.core.somaxconn=65535 net.ipv4.tcp_max_syn_backlog=65535; for p in 5301 5302 5303 5304; do [ -f hold-serve-$p.pid ] && kill -0 "$(cat hold-serve-$p.pid)" 2>/dev/null || { setsid ./hold serve $p >hold-serve-$p.log 2>&1 </dev/null & echo $! >hold-serve-$p.pid; }; done; echo "servers $(cat hold-serve-530?.pid | tr "\n" " ")"'
	c 'sysctl -qw net.ipv4.tcp_tw_reuse=1 net.ipv4.ip_local_port_range="1024 65535"; ulimit -n 1048576; echo client sysctls'
}
# One of the many clients: odd, as hold.c with no bits binds <src> | 1, so a flood and a holder from
# here are one source
src() { if [ "$1" = 4 ]; then echo 203.0.113.11; else echo 2001:db8:c::11; fi; }
dst() { if [ "$1" = 4 ]; then echo $SRV4; else echo $SRV6; fi; }
RCTR="p_LAN.WAN.source-connection-rate p_LAN.WAN.source-connection-limit p_LAN.WAN.default"

setup() {
	for h in "$CLIENT" "$ROUTER" "$SERVER"; do
		tar -C "$HERE" -cf - occ.py frag.py flood.c | x "$h" 'mkdir -p /root/tp && tar -C /root/tp -xf -'
	done
	c 'cd /root/tp && gcc -O2 -static -pthread -o flood flood.c && echo flood built'
	c 'cat /root/tp/flood' | s 'cat >/root/tp/flood && chmod +x /root/tp/flood'
	if [ -n "${DNSLOAD:-}" ]; then
		c 'cat >/root/tp/dnsload && chmod +x /root/tp/dnsload' <"$DNSLOAD"
	fi
}

ratelegit() {
	configure "$1" || return 1
	serve
	local fam a b out
	for fam in 4 6; do
		for p in ${PATTERNS:-"page 6" "page 100" "office" "office4" "burst"}; do
			a=$(ctr $RCTR)
			case "$p" in
			"page 6") out=$(c "ulimit -n 1048576; python3 /root/tp/occ.py page $(src $fam) $(dst $fam) 5301 100 6" | tail -1) ;;
			"page 100") out=$(c "ulimit -n 1048576; python3 /root/tp/occ.py page $(src $fam) $(dst $fam) 5301 100 100" | tail -1) ;;
			office) out=$(c "ulimit -n 1048576; python3 /root/tp/occ.py page $(src $fam) $(dst $fam) 5301 100 6 30 2" | tail -1) ;;
			office4) out=$(c "ulimit -n 1048576; python3 /root/tp/occ.py page $(src $fam) $(dst $fam) 5301 100 6 30 4" | tail -1) ;;
			burst) out=$(c "ulimit -n 1048576; python3 /root/tp/occ.py burst $(src $fam) $(dst $fam) 5301 500" | tail -1) ;;
			esac
			b=$(ctr $RCTR)
			log "ratelegit $1 IPv$fam $p: $out | router before $a | after $b"
			# The next pattern starts with the bucket full again
			sleep "${GAPS:-15}"
		done
	done
}

rateflood() {
	configure "$1" || return 1
	serve
	local fam a b i
	for fam in 4 6; do
		r 'conntrack -F >/dev/null 2>&1; true'
		a=$(ctr $RCTR)
		c "ulimit -n 1048576; python3 /root/tp/occ.py flood $(src $fam) $(dst $fam) 5301,5302,5303,5304 $2 $3" >"$OUT/rateflood-$fam.txt" 2>&1 &
		local pid=$!
		for i in $(seq 1 $(( $3 / 5 + 1 ))); do
			sleep 5
			r "echo t=$((i * 5)) ct=\$(cat /proc/sys/net/netfilter/nf_conntrack_count) tw=\$(conntrack -L -p tcp --state TIME_WAIT 2>/dev/null | wc -l)" >>"$OUT/rateflood-ct-$fam.txt"
		done
		wait $pid
		b=$(ctr $RCTR)
		log "rateflood $1 IPv$fam $2/s for $3 s: $(tail -1 "$OUT/rateflood-$fam.txt") | table $(tail -1 "$OUT/rateflood-ct-$fam.txt"), most $(awk -F'ct=' '{split($2, a, " "); if (a[1] > m) m = a[1]} END {print m}' "$OUT/rateflood-ct-$fam.txt") | router before $a | after $b"
	done
}

refusecost() {
	configure "$1" || return 1
	serve
	local port=$2 hold=$3 fam rate mac a b smp res busy
	shift 3
	mac=$(r 'cat /sys/class/net/eth1/address')
	for fam in ${FAMS:-4 6}; do
		r 'conntrack -F >/dev/null 2>&1; true'
		if [ "$hold" -gt 0 ]; then
			c "cd /root/tp; ulimit -n 1048576; setsid ./hold dial $fam $(src $fam) 0 $(dst $fam) 5301 $hold 2000 10 0 >hold-rc.log 2>&1 </dev/null & echo \$! >hold-rc.pid"
			c "for i in \$(seq 1 60); do grep -q 'up=$hold ' /root/tp/hold-rc.log && break; sleep 1; done; tail -1 /root/tp/hold-rc.log"
		fi
		for rate in $@; do
			a=$(ctr $RCTR)
			r "sh /root/tp/sample.sh 2 8 $port $fam" >"$OUT/.sample" 2>&1 &
			res=$(c "/root/tp/flood eth1 $mac $fam syn $(src $fam) $(dst $fam) $port 12 4 0 $((rate / 4))" 2>&1 | tail -1)
			wait
			b=$(ctr $RCTR)
			smp=$(cat "$OUT/.sample")
			busy=$(field "$smp" busy)
			log "refusecost $1 port $port hold $hold IPv$fam $rate/s: $res | router $smp | us-per-packet $(awk -v b="${busy%\%}" -v r="$rate" 'BEGIN { printf "%.2f", b / 100 * 6 / r * 1e6 }') | before $a | after $b"
		done
		if [ "$hold" -gt 0 ]; then
			log "refusecost: the held connections: $(c 'tail -1 /root/tp/hold-rc.log')"
			c 'kill "$(cat /root/tp/hold-rc.pid)" 2>/dev/null; rm -f /root/tp/hold-rc.pid'
			sleep 3
		fi
	done
}

# selfflood <case> <kind> <spoof> <rate> <seconds>
selfflood() {
	configure "$1" || return 1
	local kind=$2 spoof=$3 rate=$4 secs=$5 fam rmac a b dport=22 bits
	rmac=$(r 'cat /sys/class/net/eth2/address')
	# The router's management address, for the client's probe through its management port
	local mgmt=${ROUTER#*@}
	# The other source: on IPv4 another address of the /24, outside what a spoofed flood uses (its
	# upper half); on IPv6 another /64, which the case's wanroute routes through the server
	s 'ip addr add 198.51.100.3/24 dev eth1 2>/dev/null; ip -6 addr add 2001:db8:b:1::3/64 dev eth1 nodad 2>/dev/null; true'
	for fam in 4 6; do
		local target=$RTRW4 from=$SRV4 other=198.51.100.3
		[ "$spoof" -gt 0 ] && from=198.51.100.128 && [ "$spoof" -gt 7 ] && spoof=7
		[ "$fam" = 6 ] && target=$RTRW6 from=$SRV6 other=2001:db8:b:1::3 spoof=$3
		r 'conntrack -F >/dev/null 2>&1; true'
		a=$(r "sh /root/tp/router.sh stats; conntrack -S | awk '{for (i = 1; i <= NF; i++) {split(\$i, kv, \"=\"); if (kv[1] == \"drop\") d += kv[2]; if (kv[1] == \"early_drop\") e += kv[2]}} END {print \"drop=\" d \" early_drop=\" e}'")
		# The probes: another WAN source's connection to the router's WAN SSH, and the client's to its
		# management SSH (a port outside every zone pair but the management zone's), with a ping of the
		# router's LAN address, the box's own reply to a new connection
		s "setsid python3 /root/tp/occ.py probe $other $target 22 $((secs + 4)) >/root/tp/selfprobe.txt 2>&1 </dev/null &"
		c "setsid python3 /root/tp/occ.py probe any $mgmt 22 $((secs + 4)) $([ "$fam" = 4 ] && echo $RTRL4 || echo $RTRL6) >/root/tp/selfprobe.txt 2>&1 </dev/null &"
		r "sh /root/tp/sample.sh 2 $((secs - 4)) 22 $fam" >"$OUT/.sample" 2>&1 &
		local res
		res=$(s "/root/tp/flood eth1 $rmac $fam $kind $from $target $dport $secs 4 $spoof $((rate / 4))" 2>&1 | tail -1)
		wait
		sleep 6
		b=$(r "sh /root/tp/router.sh stats; conntrack -S | awk '{for (i = 1; i <= NF; i++) {split(\$i, kv, \"=\"); if (kv[1] == \"drop\") d += kv[2]; if (kv[1] == \"early_drop\") e += kv[2]}} END {print \"drop=\" d \" early_drop=\" e}'")
		local cp sp
		sleep 2
		local summ='{n[$1 " " $2]++; if ($2 == "ok" && $3 != "") {if ($3 > m[$1]) m[$1] = $3}} END {for (k in n) printf "%s=%d ", k, n[k]; for (k in m) printf "%s-max-ms=%d ", k, m[k]}'
		cp=$(c 'cat /root/tp/selfprobe.txt' | sed 's/^probe/mgmt-ssh/' | awk "$summ")
		sp=$(s 'cat /root/tp/selfprobe.txt' | sed 's/^probe/wan-ssh-other-source/' | awk "$summ")
		log "selfflood $1 IPv$fam $kind spoof=$spoof $rate/s: $res | router $(cat "$OUT/.sample") | probes: $cp$sp | before $a | after $b | refused $(ctr p_WAN.self.source-connection-limit p_WAN.self.source-connection-rate p_WAN.self.default)"
	done
}

frag() {
	configure "$1" || return 1
	local mac fam got
	mac=$(r 'cat /sys/class/net/eth1/address')
	s 'pkill -f "frag.py recv" 2>/dev/null; true'
	s "setsid python3 /root/tp/frag.py recv 60 >/root/tp/fragrecv.json 2>&1 </dev/null &"
	sleep 1
	local a b
	a=$(r "nft list chain inet flintwall pair_LAN.WAN | grep -c . ; conntrack -S | head -1")
	c "python3 /root/tp/frag.py send eth1 $mac $2" | tee -a "$OUT/scale2b.log"
	sleep 62
	got=$(s 'cat /root/tp/fragrecv.json')
	log "frag $1: arrived $got"
	printf '%s\n' "$got" >"$OUT/frag-$1.json"
}

fragcost() {
	configure "$1" || return 1
	local pps=$2 secs=$3 mac c0 smp
	shift 3
	mac=$(r 'cat /sys/class/net/eth1/address')
	for c0 in "$@"; do
		r 'conntrack -F >/dev/null 2>&1; true'
		r "sh /root/tp/sample.sh 2 $((secs - 4)) 7000 4" >"$OUT/.sample" 2>&1 &
		local res
		res=$(c "python3 /root/tp/frag.py blast eth1 $mac $c0 $pps $secs" | tail -1)
		wait
		smp=$(cat "$OUT/.sample")
		log "fragcost $1 $c0 $pps/s: $res | router $smp | us-per-datagram $(awk -v b="$(field "$smp" busy | tr -d %)" -v r="$pps" 'BEGIN { printf "%.2f", b / 100 * 6 / r * 1e6 }')"
	done
}

# dnsburst <case> <through|box> <rate> <seconds> <workers>
dnsburst() {
	configure "$1" || return 1
	local where=$2 rate=$3 secs=$4 workers=$5 fam a b out t
	# The server's unbound: any name under lab.example answers, from its own data
	s 'cat >/root/tp/unbound.conf <<EOF
server:
	interface: 0.0.0.0
	interface: ::
	access-control: 0.0.0.0/0 allow
	access-control: ::/0 allow
	num-threads: 4
	so-reuseport: yes
	# Answers from the address asked, as the server has others on the same port
	interface-automatic: yes
	username: ""
	chroot: ""
	pidfile: /root/tp/unbound.pid
	local-zone: "lab.example." redirect
	local-data: "lab.example. 60 A 192.0.2.99"
	local-data: "lab.example. 60 AAAA 2001:db8:a::99"
	do-daemonize: yes
	use-syslog: no
	logfile: /root/tp/unbound.log
	verbosity: 0
EOF
	[ -f /root/tp/unbound.pid ] && kill "$(cat /root/tp/unbound.pid)" 2>/dev/null; sleep 1; ip addr add 198.51.100.53/24 dev eth1 2>/dev/null; unbound -c /root/tp/unbound.conf && echo "server unbound up"'
	for fam in 4 6; do
		if [ "$where" = box ]; then t=$([ "$fam" = 4 ] && echo $RTRL4 || echo "[$RTRL6]"); else t=$([ "$fam" = 4 ] && echo $SRV4 || echo "[$SRV6]"); fi
		r 'conntrack -F >/dev/null 2>&1; true'
		a=$(r 'sh /root/tp/router.sh stats')
		r "sh /root/tp/sample.sh 2 $((secs - 3)) 53 $fam" >"$OUT/.sample" 2>&1 &
		(for i in $(seq 1 $((secs / 2 + 2))); do r "echo ct=\$(cat /proc/sys/net/netfilter/nf_conntrack_count)"; sleep 2; done) >"$OUT/dns-ct.txt" 2>&1 &
		local mon=$!
		out=$(c "/root/tp/dnsload -server $t:53 -fresh -workers $workers -rate $rate -secs $secs -count 1000 -type $([ "$fam" = 4 ] && echo A || echo AAAA)" 2>&1 | tail -1)
		wait
		sleep 8
		b=$(r 'sh /root/tp/router.sh stats')
		log "dnsburst $1 $where IPv$fam $rate/s x $secs s, $workers workers: $out | router $(cat "$OUT/.sample") | table most $(awk -F= '{if ($2 > m) m = $2} END {print m}' "$OUT/dns-ct.txt") | before $a | after $b"
	done
	s 'kill "$(cat /root/tp/unbound.pid)" 2>/dev/null; true'
}

# longlived <case> <n> <minutes>
longlived() {
	configure "$1" || return 1
	s 'cd /root/tp; [ -f hold-serve.pid ] && kill -0 "$(cat hold-serve.pid)" 2>/dev/null || { sysctl -qw net.core.somaxconn=65535 net.ipv4.tcp_max_syn_backlog=65535; setsid ./hold serve 5301 >hold-serve.log 2>&1 </dev/null & echo $! >hold-serve.pid; }'
	local n=$2 mins=$3 fam
	for fam in 4 6; do
		local s0 b0
		if [ "$fam" = 4 ]; then s0=203.0.113.1 b0=8; else s0=2001:db8:c::1 b0=16; fi
		c "cd /root/tp; ulimit -n 1048576; setsid ./hold dial $fam $s0 $b0 $(dst $fam) 5301 $n 2000 10 0 >hold-active$fam.log 2>&1 </dev/null & echo \$! >hold-active$fam.pid"
		# The idle ones from other addresses of the many clients, so their tuples are their own
		if [ "$fam" = 4 ]; then s0=203.0.113.129; else s0=2001:db8:c::8000:1; fi
		c "cd /root/tp; ulimit -n 1048576; setsid ./hold dial $fam $s0 $((b0 - 1)) $(dst $fam) 5301 $n 2000 600 0 >hold-idle$fam.log 2>&1 </dev/null & echo \$! >hold-idle$fam.pid"
	done
	sleep 30
	log "longlived $1: held $(c 'for f in /root/tp/hold-active4.log /root/tp/hold-idle4.log /root/tp/hold-active6.log /root/tp/hold-idle6.log; do echo "$f: $(tail -1 $f)"; done' | tr '\n' ' ')"
	local end=$(( $(date +%s) + mins * 60 ))
	r 'sh /root/tp/router.sh stats' >"$OUT/longlived-stats-start.txt"
	while [ "$(date +%s)" -lt "$end" ]; do
		{
			echo "t=$(date +%H:%M:%S) $(r "echo ct=\$(cat /proc/sys/net/netfilter/nf_conntrack_count) est=\$(conntrack -L -p tcp --state ESTABLISHED 2>/dev/null | wc -l); sh /root/tp/router.sh stats")"
			c 'for f in active4 idle4 active6 idle6; do echo "$f: $(tail -1 /root/tp/hold-$f.log)"; done' | tr '\n' ' '
			echo
		} >>"$OUT/longlived.txt"
		sleep 30
	done
	r 'sh /root/tp/router.sh stats' >"$OUT/longlived-stats-end.txt"
	log "longlived $1 end: $(tail -2 "$OUT/longlived.txt" | tr '\n' ' ')"
	c 'for f in active4 idle4 active6 idle6; do kill "$(cat /root/tp/hold-$f.pid)" 2>/dev/null; rm -f /root/tp/hold-$f.pid; done; true'
}

while [ $# -gt 0 ]; do
	case "$1" in
	setup) setup ;;
	ratelegit) ratelegit "$2"; shift ;;
	rateflood) rateflood "$2" "$3" "$4"; shift 3 ;;
	refusecost) cs=$2 port=$3 hold=$4; shift 4; refusecost "$cs" "$port" "$hold" $(printf '%s' "$1" | tr ',' ' ') ;;
	selfflood) selfflood "$2" "$3" "$4" "$5" "$6"; shift 5 ;;
	frag) frag "$2" "$3"; shift 2 ;;
	fragcost) cs=$2 pps=$3 secs=$4; shift 4; fragcost "$cs" "$pps" "$secs" $(printf '%s' "$1" | tr ',' ' ') ;;
	dnsburst) dnsburst "$2" "$3" "$4" "$5" "$6"; shift 5 ;;
	longlived) longlived "$2" "$3" "$4"; shift 3 ;;
	*) echo "unknown command $1"; exit 2 ;;
	esac
	shift
done

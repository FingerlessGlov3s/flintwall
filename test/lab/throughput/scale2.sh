#!/usr/bin/env bash
# Scaling round 2, part A (docs/design/scaling.md): commits under load, a full conntrack
# table, port forwards at scale, and a soak. Run from the dev machine like run.sh, after
# `run.sh setup` (which this needs for the scripts, binaries and peers), with the same environment:
#   CLIENT=root@<client> ROUTER=root@<router> SERVER=root@<server> OUT=<dir> bash scale2.sh <command>...
# Commands:
#   commitload <case>    configure <case> (run.sh's words, which should include hold), then for each
#                        family: HOLDN held connections (hold.c) that must outlive everything, a ping
#                        every 2 ms and iperf3 at a steady rate through the router, and commit.sh's
#                        loop of commits and reconciles in the middle, first alone ("steady") and then
#                        with a flood of new connections at FLOODRATE a second ("flood"), each window
#                        ending with a 0.2 s outage the probes must see (the positive control). The
#                        flood's run with no commits is the reference for it. Raw logs in $OUT/cl-*.
#   ctfull <case> <n>    configure <case> and fill conntrack with <n> held connections a family (see
#                        ctfull below)
#   dnat <n>             <n> port forwards, both families (see dnat below)
#   soak <seconds> <case>  mixed steady traffic and commits for <seconds>, sampling the daemons (see soak)
set -u
: "${CLIENT:?}" "${ROUTER:?}" "${SERVER:?}" "${OUT:?a directory outside the repo}"
SSH=${SSH:-ssh}
HERE=$(cd "$(dirname "$0")" && pwd)
export MSYS_NO_PATHCONV=1
mkdir -p "$OUT"
SRV4=198.51.100.2 SRV6=2001:db8:b::2
PY=${PY:-python3}
# A Windows Python reads Windows paths
wp() { cygpath -w "$1" 2>/dev/null || echo "$1"; }
HOLDN=${HOLDN:-20000} FLOODRATE=${FLOODRATE:-50000} ROUNDS=${ROUNDS:-2} GAP=${GAP:-4} CTRL=${CTRL:-15}
IPERF_RATE=${IPERF_RATE:-500M}

x() { local h=$1; shift; timeout "${XT:-900}" "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$h" "$@"; }
c() { x "$CLIENT" "$@"; }
r() { x "$ROUTER" "$@"; }
s() { x "$SERVER" "$@"; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT/scale2.log"; }

# cldelta <before> <after>: router.sh stats lines, as what changed between them: records written,
# what logd took, what was lost, and the daemons' memory after
cldelta() {
	printf '%s\n%s\n' "$1" "$2" | awk '{ for (i = 1; i <= NF; i++) { split($i, kv, "="); v[NR, kv[1]] = kv[2] } }
		END { printf "records +%d, logd received +%d, lost-log-messages +%d, lost-events +%d, lost-starts +%d, late-messages +%d; core %s kB, helper %s kB, conntrack %s",
			v[2, "records"] - v[1, "records"], v[2, "logd-received-core"] - v[1, "logd-received-core"], v[2, "lost-log-messages"] - v[1, "lost-log-messages"],
			v[2, "lost-events"] - v[1, "lost-events"], v[2, "lost-starts"] - v[1, "lost-starts"], v[2, "late-messages"] - v[1, "late-messages"], v[2, "core-rss-kb"], v[2, "helper-rss-kb"], v[2, "conntrack"] }'
}

# epoch <host>: the host's clock, for lining the client's probes up with the router's commits
epoch() { x "$1" 'date +%s.%N'; }

# The server's holder, both families on 5301, started once and left running
serve() {
	s 'cd /root/tp; [ -f hold-serve.pid ] && kill -0 "$(cat hold-serve.pid)" 2>/dev/null || { sysctl -qw net.core.somaxconn=65535 net.ipv4.tcp_max_syn_backlog=65535; setsid ./hold serve 5301 >hold-serve.log 2>&1 </dev/null & echo $! >hold-serve.pid; }; echo "server holder $(cat hold-serve.pid)"'
}

# hold_start <tag> <fam> <n> <rate> <every>: n held connections from the many clients, checked every
# <every> seconds, until stopped; waits until they're all up or 120 s
hold_start() {
	local tag=$1 fam=$2 n=$3 rate=$4 every=$5 src dst bits
	if [ "$fam" = 4 ]; then src=203.0.113.1 dst=$SRV4 bits=8; else src=2001:db8:c::1 dst=$SRV6 bits=16; fi
	c "cd /root/tp; setsid ./hold dial $fam $src $bits $dst 5301 $n $rate $every 0 >hold-$tag.log 2>&1 </dev/null & echo \$! >hold-$tag.pid"
	c "for i in \$(seq 1 120); do l=\$(grep -o 'up=[0-9]*' /root/tp/hold-$tag.log | tail -1); [ \"\${l#up=}\" = $n ] && break; sleep 1; done; tail -1 /root/tp/hold-$tag.log"
}

# hold_stop <tag>: SIGTERM by its pid file, and its last lines
hold_stop() {
	c "cd /root/tp; [ -f hold-$1.pid ] && kill \"\$(cat hold-$1.pid)\" 2>/dev/null; rm -f hold-$1.pid; sleep 2; tail -3 hold-$1.log"
}

# established <fam>: the router's ESTABLISHED entries to the holder's port
established() {
	r "conntrack -L -f ipv$1 -p tcp --dport 5301 2>/dev/null | grep -c ESTABLISHED"
}

# outage: 0.2 s of every forwarded packet dropped, in a table of its own ahead of Flintwall's, so the
# probes' sensitivity is shown in the same run; the table goes at once, by name
OUTAGE='nft add table inet tpoutage && nft add chain inet tpoutage f "{ type filter hook forward priority -500; }" && nft add rule inet tpoutage f drop && date +outage-start=%s.%N && sleep 0.2 && nft delete table inet tpoutage && date +outage-end=%s.%N'

commitload() {
	local cs=$1 fam srv mac src bits load win off
	XT=1800 bash "$HERE/run.sh" configure "$cs" | tee -a "$OUT/scale2.log"
	serve
	mac=$(r 'cat /sys/class/net/eth1/address')
	# Long enough for the commits even at 7 s each, as a full table's made them before (A-816), and
	# the outage after them
	win=$((CTRL + ROUNDS * 5 * (GAP + 7) + 15))
	for fam in ${FAMS:-4 6}; do
		if [ "$fam" = 4 ]; then srv=$SRV4 src=203.0.113.1 bits=8; else srv=$SRV6 src=2001:db8:c::1 bits=16; fi
		log "$cs IPv$fam: holding $HOLDN: $(hold_start "E$fam" "$fam" "$HOLDN" 10000 2)"
		log "$cs IPv$fam: established before: $(established "$fam")"
		# The flood's reference: the same flood with no commits
		local st0 st1
		st0=$(r 'sh /root/tp/router.sh stats')
		log "$cs IPv$fam flood reference: $(XT=$((win + 60)) c "FLOOD_RX=1 /root/tp/flood eth1 $mac $fam syn $src $srv 5201 30 4 $bits $((FLOODRATE / 4))" 2>&1 | tail -1)"
		sleep 6
		st1=$(r 'sh /root/tp/router.sh stats')
		log "$cs IPv$fam flood reference connection log: $(cldelta "$st0" "$st1")"
		for load in steady flood; do
			local tag="cl-$cs-v$fam-$load"
			# The clocks, to line the client's probes up with the router's commits
			off=$("$PY" -c "import sys; print(float(sys.argv[1]) - float(sys.argv[2]))" "$(epoch "$ROUTER")" "$(epoch "$CLIENT")" 2>/dev/null || echo 0)
			echo "router-minus-client=$off" >"$OUT/$tag.clock"
			st0=$(r 'sh /root/tp/router.sh stats')
			c "ping -D -n -i 0.002 -W 1 -c $((win * 500)) $srv" >"$OUT/$tag.ping" 2>&1 &
			c "iperf3 -c $srv -P 4 -b $IPERF_RATE -t $win -i 1 --forceflush" >"$OUT/$tag.iperf" 2>&1 &
			[ "$load" = flood ] && XT=$((win + 60)) c "FLOOD_RX=1 /root/tp/flood eth1 $mac $fam syn $src $srv 5201 $((win - 5)) 4 $bits $((FLOODRATE / 4))" >"$OUT/$tag.flood" 2>&1 &
			sleep "$CTRL"
			r "cd /root/tp; : >commits.log; ./commit.sh loop $ROUNDS $GAP >/dev/null 2>&1; cat commits.log" >"$OUT/$tag.commits"
			sleep 3
			r "$OUTAGE" >"$OUT/$tag.outage" 2>&1
			wait
			sleep 6
			st1=$(r 'sh /root/tp/router.sh stats')
			log "$tag: commits $(awk '{for (i = 1; i <= NF; i++) if ($i ~ /^ms=/) print substr($i, 4)}' "$OUT/$tag.commits" | tr '\n' ' ')"
			[ "$load" = flood ] && log "$tag: flood $(tail -1 "$OUT/$tag.flood")"
			log "$tag: connection log $(cldelta "$st0" "$st1")"
			log "$tag: established now $(established "$fam"), holder $(c "tail -1 /root/tp/hold-E$fam.log")"
			"$PY" "$(wp "$HERE/scale2probe.py")" "$(wp "$OUT/$tag")" | tee -a "$OUT/scale2.log"
		done
		log "$cs IPv$fam: holder stopped: $(hold_stop "E$fam" | tr '\n' ' ')"
	done
}

# reach <label>: what gets through and what reaches the box, from outside it: a new SSH session to
# the router from here, and 1,000 new connections through it on each family (flood's answers)
reach() {
	local t0 t1 rc fam src dst bits res
	t0=$(date +%s%N)
	timeout 25 "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$ROUTER" true >/dev/null 2>&1
	rc=$?
	t1=$(date +%s%N)
	local line="$1: new ssh to the box rc=$rc in $(( (t1 - t0) / 1000000 )) ms"
	for fam in 4 6; do
		if [ "$fam" = 4 ]; then src=203.0.113.1 dst=$SRV4 bits=8; else src=2001:db8:c::1 dst=$SRV6 bits=16; fi
		res=$(c "FLOOD_RX=1 /root/tp/flood eth1 $MAC $fam syn $src $dst 5201 2 1 $bits 500" 2>&1 | tail -1)
		line="$line | IPv$fam new through: $(echo "$res" | grep -o 'answered=[0-9]* answered-pct=[0-9.]*') of $(echo "$res" | grep -o 'sent=[0-9]*')"
	done
	log "$line"
}

# hold_wait <tag> <n>: until the holder has opened n and none is pending, or 180 s
hold_wait() {
	c "for i in \$(seq 1 180); do l=\$(tail -1 /root/tp/hold-$1.log); case \"\$l\" in *opened=$2\ *pending=0\ *) break ;; esac; sleep 1; done; tail -1 /root/tp/hold-$1.log"
}

# ctfull <case> <n>: fill conntrack with n held connections a family (hold.c, real and established,
# so assured: the kernel's early drop can't take them) past the case's max-entries, and see what the
# box does while it's full and as it drains: new connections through it and to it, the ones it
# already had (HOLDE a family, and an SSH session opened before), its own (ctmon's ping), the alarm,
# the daemons, the connection view. Nothing is asked of the router over SSH while it's full, as a new
# session is one of the things refused: ctmon, started before, writes what it sees, and the view's
# timing (AT) once it's full.
ctfull() {
	local cs=$1 n=$2 t0 t1 kpid
	XT=1800 bash "$HERE/run.sh" configure "$cs" | tee -a "$OUT/scale2.log"
	# CTPREP: a command on the router before the fill, such as the kernel's own bucket count back,
	# which a setting removed leaves as it was (CT-3)
	[ -n "${CTPREP:-}" ] && r "$CTPREP" | tee -a "$OUT/scale2.log"
	tar -C "$HERE" -cf - ctmon.sh | r 'tar -C /root/tp -xf - && chmod +x /root/tp/ctmon.sh'
	serve
	s 'cd /root/tp; [ -f hold-serve2.pid ] && kill -0 "$(cat hold-serve2.pid)" 2>/dev/null || { setsid ./hold serve 5302 >hold-serve2.log 2>&1 </dev/null & echo $! >hold-serve2.pid; }; echo "server holder 2: $(cat hold-serve2.pid)"'
	MAC=$(r 'cat /sys/class/net/eth1/address')
	local at=$(( $(r 'date +%s') + ${FILLSECS:-90} ))
	r "cd /root/tp; AT=$at setsid ./ctmon.sh 2 >ctmon.log 2>&1 </dev/null & echo \$! >ctmon.pid; echo ctmon \$(cat ctmon.pid), the view timed after $at"
	# A session opened before, which must outlive the full table; the loop ends when its session
	# does (a write to it fails), or it outlives this run on the router
	x "$ROUTER" 'while date +%s; do sleep 2; done' >"$OUT/ctfull-$cs-keepalive.log" 2>&1 &
	kpid=$!
	reach "$cs before"
	log "$cs existing: $(hold_start E4 4 "${HOLDE:-5000}" 5000 2) | $(hold_start E6 6 "${HOLDE:-5000}" 5000 2)"
	t0=$(date +%s)
	c "cd /root/tp; setsid ./hold dial 4 203.0.113.1 ${FILLBITS4:-8} $SRV4 5301 $n ${FILLRATE:-20000} 10 0 >hold-F4.log 2>&1 </dev/null & echo \$! >hold-F4.pid; setsid ./hold dial 6 2001:db8:c::1 ${FILLBITS6:-16} $SRV6 5302 $n ${FILLRATE:-20000} 10 0 >hold-F6.log 2>&1 </dev/null & echo \$! >hold-F6.pid"
	log "$cs filling: F4 $(hold_wait F4 "$n") | F6 $(hold_wait F6 "$n") after $(( $(date +%s) - t0 )) s"
	sleep 10
	reach "$cs full"
	log "$cs full, existing: E4 $(c 'tail -1 /root/tp/hold-E4.log') | E6 $(c 'tail -1 /root/tp/hold-E6.log')"
	log "$cs full, the session from before: last line $(tail -1 "$OUT/ctfull-$cs-keepalive.log") at $(date +%s)"
	# Wait for the view's timing, then drain: every fill connection closed
	sleep "${FULLHOLD:-30}"
	log "$cs draining: $(hold_stop F4 | tail -1) | $(hold_stop F6 | tail -1)"
	t0=$(date +%s)
	local i res
	for i in $(seq 1 60); do
		res=$(c "FLOOD_RX=1 /root/tp/flood eth1 $MAC 4 syn 203.0.113.1 $SRV4 5201 1 1 8 200" 2>&1 | tail -1)
		case "$res" in *answered-pct=9[5-9]* | *answered-pct=100*) break ;; esac
	done
	log "$cs drained: new connections answered again after $(( $(date +%s) - t0 )) s ($res)"
	reach "$cs after"
	log "$cs after, existing: E4 $(hold_stop E4 | tail -1) | E6 $(hold_stop E6 | tail -1)"
	kill "$kpid" 2>/dev/null
	log "$cs the session from before: $(awk 'NR > 1 && $1 - p > 5 { g++ } { p = $1 } END { printf "%d lines, %d gaps over 5 s", NR, g }' "$OUT/ctfull-$cs-keepalive.log")"
	sleep "${CLEARWAIT:-5}"
	r 'cd /root/tp; kill "$(cat ctmon.pid)"; rm -f ctmon.pid; cat ctmon.log' >"$OUT/ctfull-$cs-ctmon.log"
	grep '^view:' "$OUT/ctfull-$cs-ctmon.log" | tee -a "$OUT/scale2.log"
	awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^(ct|drop|early-drop|alarms|self4|self6|core|api-ms)=/) printf "%s ", $i; print "" }' "$OUT/ctfull-$cs-ctmon.log" | uniq -c -f0 | tail -60 >"$OUT/ctfull-$cs-ctmon.short"
}

# dnat <n>: n port forwards a family (scalegen's fwd<n>, or with PMAP=1 its pmap<n>, n port-map
# entries and n IPv6 pinholes behind one row each) on top of one rule, conntrack's close timeout at
# 1 s so a flood from one source finds its ports free. Measures the commit (the case's, and one more
# forward added and removed), the table's shape, every forward end to end with the deny checks
# (fwdcheck.py), new connections LAN to WAN past the rows (run.sh's connrate at RATES), new
# connections through the last forward from the WAN side (FWDRATES, a flood from the server's one
# address), and iperf3 through it. One row a rate and family in $OUT/dnat.tsv.
dnat() {
	local n=$1 cs words fam rate last dst res smp port t0 t1
	if [ "${PMAP:-0}" = 1 ]; then words="n1+pmap$n"; else words="n1+fwd$n"; fi
	cs="gen-$words+close1+ct4000000"
	local DT=$OUT/dnat.tsv
	[ -f "$DT" ] || printf 'case\tfamily\twhat\trate\tanswered_pct\tp50_us\tp99_us\tbusy\tus_per_conn\tmbps\n' >"$DT"
	XT=1800 bash "$HERE/run.sh" configure "$cs" | tee -a "$OUT/scale2.log" | grep -E 'commit-seconds|ready' | sed "s/^/$cs: /" | tee -a "$OUT/dnat.log"
	# The shape: lines with a translation or a companion's match, and every line (a folded run is
	# one vmap line, A-819) of nat_pre and the WAN to LAN pair's chain
	r "nft list chain inet flintwall nat_pre | grep -c 'dnat'; nft list chain inet flintwall pair_WAN.LAN 2>/dev/null | grep -c 'ct status dnat'; nft list table inet flintwall | wc -l; nft list maps table inet flintwall 2>/dev/null | grep -c 'map '; nft -a list chain inet flintwall nat_pre | grep -c '# handle'; nft -a list chain inet flintwall pair_WAN.LAN 2>/dev/null | grep -c '# handle'; nft list table inet flintwall | grep -c 'vmap {'" |
		tr '\n' ' ' | awk -v c="$cs" '{ printf "%s: nat_pre lines with dnat %s, WAN to LAN companion lines %s, table lines %s, maps %s; nat_pre lines %s, WAN to LAN lines %s, vmap lines %s\n", c, $1, $2, $3, $4, $5, $6, $7 }' | tee -a "$OUT/dnat.log"
	# One more forward added, then removed: an incremental commit's time with n there
	local ack=W-FW-01,W-ADDR-IFACE
	t0=$(date +%s%N)
	r "printf '/firewall/nat add name=fwx action=dest-nat family=ipv4 in-interface=eth2 protocol=tcp dst-port=29999 to-addresses=203.0.113.250 to-ports=39999 companion-accept=yes companion-from=WAN companion-to=LAN\n/commit acknowledge=$ack message=fwx\n' | /root/tp/flint --socket /root/tp/fwroot/api.sock >/dev/null"
	t1=$(date +%s%N)
	local add=$(( (t1 - t0) / 1000000 ))
	t0=$(date +%s%N)
	r "printf '/firewall/nat remove where name=fwx\n/commit acknowledge=$ack message=fwx\n' | /root/tp/flint --socket /root/tp/fwroot/api.sock >/dev/null"
	t1=$(date +%s%N)
	log "$cs: one forward added in $add ms and removed in $(( (t1 - t0) / 1000000 )) ms, through ssh" | tee -a "$OUT/dnat.log"
	if [ "$n" -gt 0 ]; then
		c "cd /root/tp; sysctl -qw net.core.somaxconn=65535; setsid python3 fwdcheck.py listen 30000 $n >fwd-listen.log 2>&1 </dev/null & echo \$! >fwd-listen.pid; sleep 2; cat fwd-listen.log"
		for fam in 4 6; do
			if [ "$fam" = 4 ]; then dst=198.51.100.1; else dst=2001:db8:b::1; fi
			if [ "${PMAP:-0}" = 1 ] && [ "$fam" = 6 ]; then
				s "python3 /root/tp/fwdcheck.py check 6 $dst $n direct" | sed "s/^/$cs: /" | tee -a "$OUT/dnat.log"
			else
				s "python3 /root/tp/fwdcheck.py check $fam $dst $n" | sed "s/^/$cs: /" | tee -a "$OUT/dnat.log"
			fi
		done
	fi
	# New connections LAN to WAN, past the rows: run.sh's connrate on the same commit
	SKIP_CONFIGURE=1 RATES="${RATES:-25000 75000}" bash "$HERE/run.sh" connrate "$cs" >>"$OUT/scale2.log" 2>&1
	[ "$n" -gt 0 ] || return 0
	# Through the last forward, from the WAN side: the server's one address, random ports
	local rmac
	rmac=$(r 'cat /sys/class/net/eth2/address')
	last=$((n - 1))
	for fam in 4 6; do
		[ "${PMAP:-0}" = 1 ] && [ "$fam" = 6 ] && continue
		if [ "$fam" = 4 ]; then dst=198.51.100.1; src=198.51.100.2; else dst=2001:db8:b::1; src=2001:db8:b::2; fi
		for rate in ${FWDRATES:-10000 25000}; do
			r 'conntrack -F >/dev/null 2>&1; true'
			r "sh /root/tp/sample.sh 2 4 $((20000 + last)) $fam" >"$OUT/.dsample" 2>&1 &
			res=$(XT=60 s "FLOOD_RX=1 /root/tp/flood eth1 $rmac $fam syn $src $dst $((20000 + last)) 8 4 0 $((rate / 4))" 2>&1 | tail -1)
			wait
			smp=$(cat "$OUT/.dsample")
			local busy pct p50 p99
			busy=$(echo "$smp" | grep -o 'busy=[0-9.]*' | cut -d= -f2)
			pct=$(echo "$res" | grep -o 'answered-pct=[0-9.]*' | cut -d= -f2)
			p50=$(echo "$res" | grep -o 'setup-us-p50=[0-9]*' | cut -d= -f2)
			p99=$(echo "$res" | grep -o 'setup-us-p99=[0-9]*' | cut -d= -f2)
			printf '%s\t%s\tforward\t%s\t%s\t%s\t%s\t%s\t%s\t\n' "$cs" "$fam" "$rate" "$pct" "$p50" "$p99" "$busy" \
				"$(awk -v b="$busy" -v r="$rate" 'BEGIN { printf "%.1f", b / 100 * 4 * 1000000 / r }')" >>"$DT"
			log "$cs IPv$fam through forward $last at $rate/s: $res | router $smp" | tee -a "$OUT/dnat.log" >/dev/null
		done
	done
	# iperf3 through the last forward, once the checker's let its port go
	c 'cd /root/tp; [ -f fwd-listen.pid ] && kill "$(cat fwd-listen.pid)"; rm -f fwd-listen.pid'
	port=$((30000 + last))
	c "iperf3 -s -D -p $port --pidfile /root/tp/iperf3-fwd.pid"
	sleep 1
	for fam in 4 6; do
		[ "${PMAP:-0}" = 1 ] && [ "$fam" = 6 ] && continue
		if [ "$fam" = 4 ]; then dst=198.51.100.1; else dst=2001:db8:b::1; fi
		res=$(XT=60 s "iperf3 -c $dst -p $((20000 + last)) -P 4 -t 8 -f m" 2>&1 | awk '/SUM/ && /receiver/ {print $6}')
		printf '%s\t%s\tiperf3\t\t\t\t\t\t\t%s\n' "$cs" "$fam" "${res:-0}" >>"$DT"
		log "$cs IPv$fam iperf3 through forward $last: ${res:-0} Mb/s" | tee -a "$OUT/dnat.log" >/dev/null
	done
	c 'cd /root/tp; [ -f iperf3-fwd.pid ] && kill "$(cat iperf3-fwd.pid)"; rm -f iperf3-fwd.pid'
}

# soak <seconds> <case>: mixed steady traffic for <seconds> through <case> (which should include
# hold, and fwd<N> for forwards to carry), every daemon sampled by ctmon every 30 s: held
# connections (SOAKHOLD a family, checked every 10 s), iperf3 at a steady rate on each family (one
# to 5201, one to 5303), a ping a family every 200 ms, new connections at SOAKRATE a second
# (soakclient.sh, a minute a family in turn), and commit.sh's loop of commits and reconciles, a
# change every SOAKGAP seconds. Everything runs on the VMs under setsid, each with its pid file, so
# the run doesn't hang on this machine's sessions; this waits, then gathers and stops it all.
soak() {
	local dur=$1 cs=$2 mac rounds
	XT=1800 bash "$HERE/run.sh" configure "$cs" | tee -a "$OUT/scale2.log"
	[ -n "${CTPREP:-}" ] && r "$CTPREP" | tee -a "$OUT/scale2.log"
	tar -C "$HERE" -cf - ctmon.sh commit.sh soakclient.sh | r 'tar -C /root/tp -xf - && chmod +x /root/tp/*.sh'
	tar -C "$HERE" -cf - soakclient.sh | c 'tar -C /root/tp -xf - && chmod +x /root/tp/*.sh'
	serve
	s 'cd /root/tp; setsid iperf3 -s -p 5303 -D --pidfile /root/tp/iperf3-5303.pid; echo iperf3 on 5303'
	mac=$(r 'cat /sys/class/net/eth1/address')
	log "soak $cs: held $(hold_start S4 4 "${SOAKHOLD:-10000}" 5000 10) | $(hold_start S6 6 "${SOAKHOLD:-10000}" 5000 10)"
	r 'cd /root/tp; rm -f commits.log; setsid ./ctmon.sh 30 >soak-ctmon.log 2>&1 </dev/null & echo $! >ctmon.pid'
	rounds=$(( dur / (5 * ${SOAKGAP:-24}) ))
	r "cd /root/tp; setsid ./commit.sh loop $rounds ${SOAKGAP:-24} >/dev/null 2>&1 </dev/null & echo \$! >soak-commit.pid"
	c "cd /root/tp; rm -f soak-flood.log; setsid ./soakclient.sh $dur ${SOAKRATE:-5000} $mac >/dev/null 2>&1 </dev/null & echo \$! >soakclient.pid
		setsid iperf3 -c 198.51.100.2 -P 2 -b ${SOAKBW:-250M} -t $dur -i 60 --forceflush >soak-iperf4.log 2>&1 </dev/null & echo \$! >soak-iperf4.pid
		setsid iperf3 -c 2001:db8:b::2 -p 5303 -P 2 -b ${SOAKBW:-250M} -t $dur -i 60 --forceflush >soak-iperf6.log 2>&1 </dev/null & echo \$! >soak-iperf6.pid
		setsid ping -D -n -i 0.2 -w $dur 198.51.100.2 >soak-ping4.log 2>&1 </dev/null & echo \$! >soak-ping4.pid
		setsid ping -D -n -i 0.2 -w $dur 2001:db8:b::2 >soak-ping6.log 2>&1 </dev/null & echo \$! >soak-ping6.pid"
	local st0
	st0=$(r 'sh /root/tp/router.sh stats')
	log "soak $cs: started for $dur s; connection log $st0"
	sleep "$((dur + 70))"
	local st1
	st1=$(r 'sh /root/tp/router.sh stats')
	log "soak $cs: connection log over the soak: $(cldelta "$st0" "$st1")"
	log "soak $cs: held: S4 $(hold_stop S4 | tail -1) | S6 $(hold_stop S6 | tail -1)"
	r 'cd /root/tp; for p in ctmon.pid soak-commit.pid; do [ -f $p ] && kill "$(cat $p)" 2>/dev/null; rm -f $p; done; cat soak-ctmon.log' >"$OUT/soak-ctmon.log"
	r 'cat /root/tp/commits.log' >"$OUT/soak-commits.log"
	c 'cd /root/tp; for p in soakclient.pid soak-iperf4.pid soak-iperf6.pid soak-ping4.pid soak-ping6.pid; do [ -f $p ] && kill "$(cat $p)" 2>/dev/null; rm -f $p; done; cat soak-flood.log' >"$OUT/soak-flood.log"
	for f in soak-iperf4.log soak-iperf6.log soak-ping4.log soak-ping6.log; do c "cat /root/tp/$f" >"$OUT/$f"; done
	s 'cd /root/tp; [ -f iperf3-5303.pid ] && kill "$(cat iperf3-5303.pid)"; rm -f iperf3-5303.pid'
	log "soak $cs: commits $(awk '{ n++; if ($NF != "rc=0" && $0 !~ /rc=0/) bad++; for (i = 1; i <= NF; i++) if ($i ~ /^ms=/) { v = substr($i, 4); s += v; if (v > m) m = v } } END { printf "%d, %d failed, mean %.0f ms, max %d ms", n, bad, s / n, m }' "$OUT/soak-commits.log")"
	log "soak $cs: floods $(awk '{ for (i = 1; i <= NF; i++) { if ($i ~ /^answered=/) a += substr($i, 10); if ($i ~ /^sent=/) t += substr($i, 6) } } END { printf "%d runs, %d answered of %d sent", NR, a, t }' "$OUT/soak-flood.log")"
	log "soak $cs: pings $(grep -h 'packets transmitted' "$OUT/soak-ping4.log" "$OUT/soak-ping6.log" | tr '\n' ' ')"
	log "soak $cs: iperf3 $(grep -h 'SUM.*receiver' "$OUT/soak-iperf4.log" "$OUT/soak-iperf6.log" | awk '{print $6, $7}' | tr '\n' ' ')"
	awk 'NR == 1 || NR % 20 == 0 { print }' "$OUT/soak-ctmon.log" | tee -a "$OUT/scale2.log"
}

while [ $# -gt 0 ]; do
	case "$1" in
	commitload) commitload "$2"; shift ;;
	ctfull) ctfull "$2" "$3"; shift 2 ;;
	dnat) dnat "$2"; shift ;;
	soak) soak "$2" "$3"; shift 2 ;;
	*) echo "unknown command $1"; exit 2 ;;
	esac
	shift
done

#!/usr/bin/env bash
# Throughput baseline: a client VM, a router VM running Flintwall between its two test ports, and a
# server VM. Run from the dev machine, in Git Bash or any bash, with root SSH to the three VMs:
#   CLIENT=root@<client> ROUTER=root@<router> SERVER=root@<server> OUT=<dir outside the repo> \
#   FLINTWALLD=<linux/amd64 flintwalld> FLINT=<linux/amd64 flint> bash run.sh <command>...
# Commands, run in the order given:
#   setup                  copy the scripts and binaries (CONNLOG_HELPER is flintwall-connlog, the connection log, needed), bring the peers up, arm the router's dead-man timer
#   pair                   the VM pair with no router in the path: the client to the router itself
#   case <name>            configure the router as <name> and measure both families (see cases below)
#   configure <name>       configure the router as <name> and nothing else (scale2.sh measures on top)
#   small <name>           configure the router as <name> and send small UDP packets with pktgen, both families
#   connflood <name>       configure the router as <name> and start new TCP connections to the server's
#                          iperf3 port at each of RATES (connections a second), both families: what the
#                          connection log keeps up with
#   dropflood <name>       configure the router as <name>, then flood from the server's side (the WAN zone,
#                          whose default drops and logs) with SYNs and UDP, unspoofed and spoofed, while
#                          pktgen sends allowed traffic the other way: what's forwarded and what's logged
#   connrate <name>        configure the router as <name>, then for each of RATES new TCP connections a
#                          second, both families, how many the server answered through the router and
#                          how long each took to set up (flood.c with FLOOD_RX=1): the first-connection
#                          cost, one row per rate in $OUT/connrate.tsv
#   scale <name>           connrate, then small, on one commit of <name>
#   kshape <shape> <n>     no core: a hand-written ruleset of n rules in one of the shapes kshape.sh
#                          writes, to measure the kernel's own cost per rule apart from Flintwall's
#                          shape; then connrate and small packets through it
#   nic-offloads on|off    GRO, GSO and TSO on every test NIC (client, both router ports, server)
#   summary                mean and spread of everything in $OUT/results.tsv
#   teardown               stop the core, flush the router, take the peers down, disarm the timer
# Cases named gen-<words> are made by scalegen.sh from its words (such as gen-n1000+last+nolog), on
# top of base.flint, for the scaling runs (step 12 of the baseline).
# Environment: RUNS (5) runs of SECS (10) seconds with STREAMS (8) parallel TCP streams per case and
# family; LABEL names the VM shape (such as 4cpu-4q) in the results; IPERF_EXTRA adds iperf3 flags
# (such as -M 536). Results are measurements, not pass or fail; each case's sanity check prints
# "check ok" or "check FAILED" with what conntrack showed.
set -u
: "${CLIENT:?}" "${ROUTER:?}" "${SERVER:?}" "${OUT:?a directory outside the repo}"
SSH=${SSH:-ssh}
RUNS=${RUNS:-5} SECS=${SECS:-10} STREAMS=${STREAMS:-8} LABEL=${LABEL:-default}
IPERF_EXTRA=${IPERF_EXTRA:-}
# Addresses on the two test networks: documentation ranges, as in conf/base.flint and peer.sh
SRV4=198.51.100.2 SRV6=2001:db8:b::2 RTR4=192.0.2.1 RTR6=2001:db8:a::1 RTR4OUT=198.51.100.1 RTR6OUT=2001:db8:b::1
HERE=$(cd "$(dirname "$0")" && pwd)
export MSYS_NO_PATHCONV=1
mkdir -p "$OUT"
TSV=$OUT/results.tsv
[ -f "$TSV" ] || printf 'label\tcase\tfamily\trun\tmbps\tretr\tbusy\tsoftirq\tmax1\tin_kpps\tout_kpps\tcore\tct\toffload\tnat\textra\tlogd\n' >"$TSV"

# Each session is bounded (XT seconds): Windows' ssh can stay open after the far end has finished,
# with several sessions running at once, and would hold a run up.
x() { local h=$1; shift; timeout "${XT:-900}" "$SSH" -o BatchMode=yes -o ConnectTimeout=15 "$h" "$@"; }
c() { x "$CLIENT" "$@"; }
r() { x "$ROUTER" "$@"; }
s() { x "$SERVER" "$@"; }
log() { printf '%s %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$OUT/run.log"; }
field() { printf '%s\n' "$1" | tr ' ' '\n' | awk -F= -v k="$2" '$1 == k {print $2}'; }

setup() {
	# Copied through ssh's stdin rather than scp, whose Windows build misreads Git Bash's paths
	for h in "$CLIENT" "$ROUTER" "$SERVER"; do
		tar -C "$HERE" -cf - first-config.json conf peer.sh pktgen.sh router.sh sample.sh recordcheck.sh boxview.sh flood.c kshape.sh \
			hold.c commit.sh ctmon.sh fwdcheck.py soakclient.sh ispd.sh wgpeer.sh pmtu.py farhop.sh tunmon.sh |
			x "$h" 'mkdir -p /root/tp && tar -C /root/tp -xf -'
	done
	# The flood generator, built on the client and copied to the server, which may have no compiler
	c 'cd /root/tp && gcc -O2 -static -pthread -o flood flood.c && gcc -O2 -static -o hold hold.c' | tee -a "$OUT/run.log"
	c 'cat /root/tp/flood' | s 'cat >/root/tp/flood && chmod +x /root/tp/flood'
	c 'cat /root/tp/hold' | s 'cat >/root/tp/hold && chmod +x /root/tp/hold'
	# Renamed into place, as a running core holds the old file
	x "$ROUTER" 'cat >/root/tp/flintwalld.new && mv /root/tp/flintwalld.new /root/tp/flintwalld' <"${FLINTWALLD:?}"
	x "$ROUTER" 'cat >/root/tp/flint.new && mv /root/tp/flint.new /root/tp/flint' <"${FLINT:?}"
	# rules-geo's databases: GEO_DIR holds a country.mmdb and an asn.mmdb of documentation ranges
	# (written with the unit tests' MMDB writer, mmdb_test.go), never a real database
	if [ -n "${GEO_DIR:-}" ]; then
		for f in country asn; do x "$ROUTER" "cat >/root/tp/$f.mmdb" <"$GEO_DIR/$f.mmdb"; done
	fi
	# flintwall-connlog, the connection log (A-765): the core runs it, and has no other (A-802)
	x "$ROUTER" 'cat >/root/tp/flintwall-connlog.new && chmod +x /root/tp/flintwall-connlog.new && mv /root/tp/flintwall-connlog.new /root/tp/flintwall-connlog' <"${CONNLOG_HELPER:?}"
	# flintwall-hook, which pppd runs to report to the core: the PPP WANs' cases need it (CORE_EXTRA
	# then gives the core --hook /root/tp/flintwall-hook)
	if [ -n "${FLINTWALL_HOOK:-}" ]; then
		x "$ROUTER" 'cat >/root/tp/flintwall-hook.new && chmod +x /root/tp/flintwall-hook.new && mv /root/tp/flintwall-hook.new /root/tp/flintwall-hook' <"$FLINTWALL_HOOK"
	fi
	if [ -n "${FLINTWALL_LOGD:-}" ]; then
		x "$ROUTER" 'cat >/root/tp/flintwall-logd.new && mv /root/tp/flintwall-logd.new /root/tp/flintwall-logd && chmod +x /root/tp/flintwall-logd' <"$FLINTWALL_LOGD"
	fi
	r 'chmod +x /root/tp/flintwalld /root/tp/flint /root/tp/*.sh'
	c 'chmod +x /root/tp/*.sh'
	r 'sh /root/tp/router.sh deadman 14400' | tee -a "$OUT/run.log"
	c 'sh /root/tp/peer.sh client up' | tee -a "$OUT/run.log"
	s 'sh /root/tp/peer.sh server up' | tee -a "$OUT/run.log"
}

# configure <case>: the router as the case has it, and the server's routes back. Sets EXPECT.
configure() {
	local frags routes=on
	case "$1" in
	kernel) frags="" ;;
	stateless) frags="base stateless nolog" ;;
	rules) frags="base rules pair" ;;
	rules-nolog) frags="base rules pair nolog" ;;
	nat) frags="base rules pair nat"; routes=off ;;
	nat-nolog) frags="base rules pair nat nolog"; routes=off ;;
	mangle) frags="base rules pair nat mangle"; routes=off ;;
	rules-geo) frags="base rules pair geo" ;;
	rules-budget) frags="base rules pair budget" ;;
	offload) frags="base rules pair-offload nat"; routes=off ;;
	offload-nolog) frags="base rules pair-offload nat nolog"; routes=off ;;
	gen-*)
		# Written here from the case's words and copied to the router as conf/gen.flint
		sh "$HERE/scalegen.sh" "${1#gen-}" >"$OUT/gen.flint" || { log "scalegen failed for $1"; return 1; }
		x "$ROUTER" 'cat >/root/tp/conf/gen.flint' <"$OUT/gen.flint"
		# BASE names another first fragment: a tunnel's or PPP WAN's (base-wg, base-pppoe, base-l2tp)
		frags="${BASE:-base} gen"
		case "$1" in gen-nat[0-9]* | *+nat[0-9]*) routes=off ;; esac
		# A blocklist past an alias's own 4,096 entries comes by URL, served from the router's loopback
		bigset=$(echo "$1" | tr '+-' '\n\n' | sed -n 's/^set\([0-9]*\)$/\1/p')
		if [ -n "$bigset" ] && [ "$bigset" -gt 2048 ]; then
			sh "$HERE/scalegen.sh" --set-file "$bigset" | x "$ROUTER" 'mkdir -p /root/tp/www && cat >/root/tp/www/bigset.txt'
			r '[ -f /root/tp/http.pid ] && kill -0 "$(cat /root/tp/http.pid)" 2>/dev/null || { setsid python3 -m http.server 8099 --bind 127.0.0.1 --directory /root/tp/www >/root/tp/http.log 2>&1 </dev/null & echo $! >/root/tp/http.pid; }'
		fi
		# The real-box load: DHCP, DNS and HA running beside the firewall (conf/realbox.flint)
		case "$1" in *+realbox*) frags="$frags realbox" ;; esac
		;;
	*) log "unknown case $1"; return 1 ;;
	esac
	# The many clients behind the client, for the floods: routes only, nothing in the ruleset
	[ -n "$frags" ] && frags="$frags clients"
	case "$1" in
	kernel | stateless) EXPECT="ct=0" ;;
	rules*) EXPECT="ct>0 nat=0 offload=0" ;;
	nat* | mangle) EXPECT="ct>0 nat>0 offload=0" ;;
	offload*) EXPECT="ct>0 nat>0 offload>0" ;;
	gen-*stateless*) EXPECT="ct=0" ;;
	gen-*)
		EXPECT="ct>0"
		case "$1" in *+nat[0-9]* | gen-nat[0-9]*) EXPECT="$EXPECT nat>0" ;; *) EXPECT="$EXPECT nat=0" ;; esac
		;;
	esac
	s "sh /root/tp/peer.sh server routes $routes" | tee -a "$OUT/run.log"
	if [ -z "$frags" ]; then
		r 'sh /root/tp/router.sh kernel' | tee -a "$OUT/run.log"
	else
		r "CORE_EXTRA='${CORE_EXTRA:-}' LOGD='${LOGD:-1}' NODHCP='${NODHCP:-1}' ACK='${ACK:-W-FW-01,W-ADDR-IFACE}' sh /root/tp/router.sh core $frags" | tee -a "$OUT/run.log"
		# A URL alias with no data matches everything on a drop rule, so nothing is timed until it's in
		if [ -n "${bigset:-}" ] && [ "$bigset" -gt 2048 ]; then
			r "for i in \$(seq 1 150); do n=\$(nft list set inet flintwall l_big_v6 2>/dev/null | grep -o '2001:db8:f::' | wc -l); [ \$n -ge $bigset ] && break; sleep 2; done; echo big-set-v6=\$n big-set-v4=\$(nft list set inet flintwall l_big_v4 2>/dev/null | grep -o '198\.1[89]\.' | wc -l) after \$((i * 2)) s" | tee -a "$OUT/run.log"
		fi
		# The same for a geo or AS alias, until the IP database has filled its sets
		case "$1" in *geo-* | *asn-* | *realistic*)
			r "for i in \$(seq 1 60); do n=0; for s in l_geo-ok_v4 l_geo-bad_v4 l_asn-bad_v4; do nft list set inet flintwall \$s >/dev/null 2>&1 || continue; nft list set inet flintwall \$s | grep -q 'elements' || n=1; done; [ \$n = 0 ] && break; sleep 2; done; echo geo and AS sets loaded after \$((i * 2)) s" | tee -a "$OUT/run.log"
			;;
		esac
		# A tunnel's or PPP session's WAN (WAIT_WAN names its interface): up, then the server's routes
		# back again, as a PPP session's interface only exists once it is
		if [ -n "${WAIT_WAN:-}" ]; then
			r "sh /root/tp/router.sh waitwan $WAIT_WAN" | tee -a "$OUT/run.log"
			s "sh /root/tp/peer.sh server routes $routes" | tee -a "$OUT/run.log"
		fi
		r 'sh /root/tp/router.sh show' >"$OUT/ruleset-$1.txt" 2>&1
		# An experiment's own change to the compiled ruleset, run on the router (with a long
		# --reconcile-interval in CORE_EXTRA, or the core puts it back as drift)
		[ -n "${ROUTER_PREP:-}" ] && r "$ROUTER_PREP" | tee -a "$OUT/run.log"
	fi
	# Neighbours learned and the first connection made before anything is timed
	c "ping -c 2 -W 2 $SRV4 >/dev/null && ping -c 2 -W 2 $SRV6 >/dev/null" || log "WARN: $1: the server doesn't answer ping"
}

# check <sample line>: whether conntrack showed what the case is meant to do
check() {
	local ct off nat ok=ok e
	ct=$(field "$1" ct) off=$(field "$1" offload) nat=$(field "$1" nat)
	for e in $EXPECT; do
		case "$e" in
		ct=0) [ "$ct" = 0 ] || ok=FAILED ;;
		ct\>0) [ "${ct:-0}" -gt 0 ] || ok=FAILED ;;
		nat=0) [ "$nat" = 0 ] || ok=FAILED ;;
		nat\>0) [ "${nat:-0}" -gt 0 ] || ok=FAILED ;;
		offload=0) [ "$off" = 0 ] || ok=FAILED ;;
		offload\>0) [ "${off:-0}" -gt 0 ] || ok=FAILED ;;
		esac
	done
	printf 'check %s (want %s; saw ct=%s offload=%s nat=%s)' "$ok" "$EXPECT" "$ct" "$off" "$nat"
}

# measure <case> <family> <target>
measure() {
	local cs=$1 fam=$2 t=$3 i out mbps retr smp
	for i in $(seq 1 "$RUNS"); do
		r "sh /root/tp/sample.sh 3 $((SECS - 5)) 5201 $fam" >"$OUT/.sample" 2>&1 &
		[ "$i" = 1 ] && profile "$cs-v$fam" &
		out=$(c "iperf3 -c $t -P $STREAMS -t $SECS -f m $IPERF_EXTRA" 2>&1)
		wait
		smp=$(cat "$OUT/.sample")
		mbps=$(printf '%s\n' "$out" | awk '/SUM/ && /receiver/ {print $6}')
		retr=$(printf '%s\n' "$out" | awk '/SUM/ && /sender/ {print $8}')
		[ -n "$mbps" ] || { mbps=0; printf '%s\n' "$out" | tail -3 >>"$OUT/run.log"; }
		printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$LABEL" "$cs" "$fam" "$i" "$mbps" "${retr:-}" \
			"$(field "$smp" busy)" "$(field "$smp" softirq)" "$(field "$smp" max1)" "$(field "$smp" in-kpps)" "$(field "$smp" out-kpps)" \
			"$(field "$smp" core)" "$(field "$smp" ct)" "$(field "$smp" offload)" "$(field "$smp" nat)" "${IPERF_EXTRA:--}" "$(field "$smp" logd)" >>"$TSV"
		log "$LABEL $cs IPv$fam run $i: $mbps Mb/s retr ${retr:-?} | $smp | $([ "$t" = "$RTR4" ] || [ "$t" = "$RTR6" ] && echo "no check" || check "$smp")"
	done
}

run_case() {
	configure "$1" || return 1
	measure "$1" 4 "$SRV4"
	measure "$1" 6 "$SRV6"
	case "$1" in
	nat* | offload* | mangle)
		local a
		a=$(s 'sh /root/tp/peer.sh server accepted')
		if [ "$a" = "$RTR6OUT" ] || [ "$a" = "$RTR4OUT" ]; then log "$1: the server saw $a, the router's address: translated"
		else log "$1: check FAILED, the server saw $a, not the router's address"; fi
		;;
	esac
}

pair() {
	EXPECT="ct=0"
	r 'sh /root/tp/router.sh kernel' | tee -a "$OUT/run.log"
	r 'iperf3 -s -D --pidfile /root/tp/iperf3.pid'
	measure pair 4 "$RTR4"
	measure pair 6 "$RTR6"
	r 'kill $(cat /root/tp/iperf3.pid)'
}

# profile <name>: with PPROF set to the port of a test build's --pprof-listen (CORE_EXTRA on the
# router), the core's CPU profile over the middle of a run, saved as $OUT/prof-<label>-<name>.pprof
# With KPERF=1 and perf on the router, the kernel's side as well: every CPU, by symbol, as text.
profile() {
	sleep 3
	# The whole box, every task and each CPU's split, so nothing else using the CPU goes unseen
	if [ "${BOXVIEW:-1}" != 0 ]; then
		r "sh /root/tp/boxview.sh 3 $(((SECS - 5) / 3))" >"$OUT/boxview-$LABEL-$1.txt" 2>&1 </dev/null &
	fi
	if [ -n "${KPERF:-}" ]; then
		r "perf record -q -a -o /root/tp/perf.data sleep $((SECS - 5)) >/dev/null 2>&1; perf report -q -i /root/tp/perf.data --stdio --sort sym 2>/dev/null | head -60" >"$OUT/kperf-$LABEL-$1.txt" 2>&1 </dev/null &
	fi
	if [ -n "${PPROF:-}" ]; then
		# Bounded, as a profile that never ends would hold the run up
		r "timeout $((SECS + 10)) wget -q -T $((SECS + 5)) -O - 'http://127.0.0.1:$PPROF/debug/pprof/profile?seconds=$((SECS - 5))'" >"$OUT/prof-$LABEL-$1.pprof" 2>/dev/null </dev/null
	fi
	wait
}

small() {
	local mac fam a b smp sent rx
	if [ "${SKIP_CONFIGURE:-}" != 1 ]; then
		configure "$1" || return 1
	fi
	local XT=$((SECS + 45))
	mac=$(r 'cat /sys/class/net/eth1/address')
	for fam in ${FAMS:-4 6}; do
		for i in $(seq 1 "$RUNS"); do
			a=$(s 'cat /sys/class/net/eth1/statistics/rx_packets')
			r "sh /root/tp/sample.sh 3 $((SECS - 5)) 9 $fam" >"$OUT/.sample" 2>&1 &
			[ "$i" = 1 ] && profile "small-$1-v$fam" &
			sent=$(c "sh /root/tp/pktgen.sh $fam $SECS $mac 4 64" 2>&1 | tail -1)
			wait
			b=$(s 'cat /sys/class/net/eth1/statistics/rx_packets')
			rx=$(( (b - a) / SECS / 1000 ))
			smp=$(cat "$OUT/.sample")
			printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$LABEL" "small-$1" "$fam" "$i" "server-kpps=$rx" "$sent" \
				"$(field "$smp" busy)" "$(field "$smp" softirq)" "$(field "$smp" max1)" "$(field "$smp" in-kpps)" "$(field "$smp" out-kpps)" \
				"$(field "$smp" core)" "$(field "$smp" ct)" "$(field "$smp" offload)" "$(field "$smp" nat)" pktgen "$(field "$smp" logd)" >>"$TSV"
			log "$LABEL small-$1 IPv$fam run $i: client $sent | server received ${rx} kpps | router $smp"
		done
	done
}

nic_offloads() {
	log "client: $(c "sh /root/tp/peer.sh client nic-offloads $1")"
	log "server: $(s "sh /root/tp/peer.sh server nic-offloads $1")"
	log "router: $(r "sh /root/tp/router.sh nic-offloads $1")"
}

summary() {
	awk -F'\t' 'NR > 1 && $16 != "pktgen" {
		k = $1 "\t" $2 "\t" $3 "\t" $16; n[k]++; s[k] += $5; q[k] += $5 * $5
		if (!(k in mn) || $5 < mn[k]) mn[k] = $5; if ($5 > mx[k]) mx[k] = $5
		b[k] += $7; si[k] += $8; m1[k] += $9; co[k] += $12; rt[k] += $6
	}
	END {
		printf "%-12s %-14s %-4s %-8s %3s %8s %7s %8s %8s %6s %6s %6s %6s %8s\n", "label", "case", "fam", "extra", "n", "mean", "sd", "min", "max", "busy", "sirq", "max1", "core", "retr"
		for (k in n) { split(k, f, "\t"); m = s[k] / n[k]; v = q[k] / n[k] - m * m; if (v < 0) v = 0
			printf "%-12s %-14s %-4s %-8s %3d %8.0f %7.0f %8.0f %8.0f %6.1f %6.1f %6.1f %6.1f %8.0f\n", f[1], f[2], "v" f[3], f[4], n[k], m, sqrt(v), mn[k], mx[k], b[k] / n[k], si[k] / n[k], m1[k] / n[k], co[k] / n[k], rt[k] / n[k] }
	}' "$TSV" | sort
}

# connflood <case>: new TCP connections from the client to the server's iperf3 port, each a SYN from a
# new source port at a fixed rate; the server answers, the client's kernel resets, so each is a whole
# connection on the router, with its record. RATES are connections a second, over 4 threads.
connflood() {
	local mac fam rate a b sent smp src dst bits
	configure "$1" || return 1
	local XT=$((SECS + 45))
	mac=$(r 'cat /sys/class/net/eth1/address')
	for fam in 4 6; do
		# From the many clients (peer.sh), so tuples aren't reused: 256 or 65,536 addresses, each with
		# a random source port
		if [ "$fam" = 4 ]; then src=203.0.113.1 dst=$SRV4 bits=8; else src=2001:db8:c::1 dst=$SRV6 bits=16; fi
		for rate in ${RATES:-10000 50000 200000}; do
			a=$(r 'sh /root/tp/router.sh stats')
			r "sh /root/tp/sample.sh 3 $((SECS - 5)) 5201 $fam" >"$OUT/.sample" 2>&1 &
			profile "connflood-$1-v$fam-$rate" &
			sent=$(c "/root/tp/flood eth1 $mac $fam syn $src $dst 5201 $SECS 4 $bits $((rate / 4))" 2>&1 | tail -1)
			wait
			# The records of the last connections are made within a few seconds
			sleep 6
			b=$(r 'sh /root/tp/router.sh stats')
			smp=$(cat "$OUT/.sample")
			log "$LABEL connflood-$1 IPv$fam $rate/s: client $sent | router $smp | before $a | after $b"
		done
	done
	# rules-geo's records, checked against the flood and the database (A-765)
	[ "$1" = rules-geo ] && XT=1800 r "sh /root/tp/recordcheck.sh $LABEL" | tee -a "$OUT/run.log"
}

# dropflood <case>: from the server's side, which is the WAN zone, SYNs and UDP to the client's network
# (dropped by the pair's default, which logs), unspoofed and with 16 bits of the source spoofed, while
# pktgen sends allowed UDP from the client. What's forwarded, the router's CPU, and what was logged.
dropflood() {
	local mac rmac fam kind spoof a b sent fwd smp src dst x0 x1
	configure "$1" || return 1
	local XT=$((SECS + 45))
	mac=$(r 'cat /sys/class/net/eth1/address')
	rmac=$(r 'cat /sys/class/net/eth2/address')
	local victim vport=1000 bits
	for fam in 4 6; do
		# The attacker's sources stay in the documentation ranges: 256 of them on IPv4, 65,536 on IPv6.
		# The victim is another source sending 5 packets a second the pair also drops: are its drops logged?
		# It's on another network than the attacker's /24 or /64, which a per-source budget (A-763) keys on;
		# VICTIM4 and VICTIM6 put it elsewhere.
		if [ "$fam" = 4 ]; then src=198.51.100.2 dst=192.0.2.2 victim=${VICTIM4:-203.0.113.77} bits=8
		else src=2001:db8:b::2 dst=2001:db8:a::2 victim=${VICTIM6:-2001:db8:b:1::77} bits=16; fi
		for kind in syn udp; do
			for spoof in 0 $bits; do
				vport=$((vport + 1))
				a=$(r 'sh /root/tp/router.sh stats; sh /root/tp/router.sh droplog')
				x0=$(s 'cat /sys/class/net/eth1/statistics/rx_packets')
				r "sh /root/tp/sample.sh 3 $((SECS - 5)) 9 $fam" >"$OUT/.sample" 2>&1 &
				profile "dropflood-$1-v$fam-$kind-$spoof" &
				s "/root/tp/flood eth1 $rmac $fam $kind $src $dst 80 $SECS 4 $spoof" >"$OUT/.flood" 2>&1 &
				s "/root/tp/flood eth1 $rmac $fam $kind $victim $dst $vport $SECS 1 0 5" >"$OUT/.victim" 2>&1 &
				sent=$(c "sh /root/tp/pktgen.sh $fam $SECS $mac 2 64" 2>&1 | tail -1)
				wait
				sleep 2
				x1=$(s 'cat /sys/class/net/eth1/statistics/rx_packets')
				fwd=$(( (x1 - x0) / SECS / 1000 ))
				b=$(r "sh /root/tp/router.sh stats; sh /root/tp/router.sh droplog; sh /root/tp/router.sh logged dpt=$vport")
				smp=$(cat "$OUT/.sample")
				log "$LABEL dropflood-$1 IPv$fam $kind spoof=$spoof: attacker $(tail -1 "$OUT/.flood") | victim $(tail -1 "$OUT/.victim") | allowed $sent, server received ~$fwd kpps | router $smp | before $a | after $b"
			done
		done
	done
}

# connrate <case>: new TCP connections at each of RATES (a second, over 4 threads, from the many
# clients), with flood.c reading the SYN-ACKs: answered is what came back through the router, and
# setup-us the time from the SYN leaving the client to its SYN-ACK arriving (both directions through
# the router: the SYN's first-packet path, the answer's established one). conntrack is emptied between
# rates, so one rate's entries don't weigh on the next. The kernel case is the lab's own ceiling.
CRT=$OUT/connrate.tsv
connrate() {
	local mac fam rate sent smp src dst bits res
	[ -f "$CRT" ] || printf 'label	case	family	rate	sent	answered	answered_pct	p50_us	p90_us	p99_us	p999_us	max_us	rsts	rx_drops	busy	softirq	max1	core	helper	logd	commit_s
' >"$CRT"
	if [ "${SKIP_CONFIGURE:-}" != 1 ]; then
		configure "$1" || return 1
	fi
	local XT=$((SECS + 60))
	mac=$(r 'cat /sys/class/net/eth1/address')
	for fam in ${FAMS:-4 6}; do
		if [ "$fam" = 4 ]; then src=203.0.113.1 dst=$SRV4 bits=8; else src=2001:db8:c::1 dst=$SRV6 bits=16; fi
		for rate in ${RATES:-25000 50000 100000 150000 200000}; do
			r 'conntrack -F >/dev/null 2>&1; true'
			sleep 1
			# The connection log's counters, when a core runs, so what it lost or wrote shows
			local st0="" st1=""
			case "$1" in kernel | kshape-*) ;; *) st0=$(r 'sh /root/tp/router.sh stats' 2>/dev/null) ;; esac
			r "sh /root/tp/sample.sh 2 $((SECS - 4)) 5201 $fam" >"$OUT/.sample" 2>&1 &
			profile "connrate-$1-v$fam-$rate" &
			res=$(c "FLOOD_RX=1 /root/tp/flood eth1 $mac $fam syn $src $dst 5201 $SECS 4 $bits $((rate / 4))" 2>&1 | tail -1)
			wait
			if [ -n "$st0" ]; then
				sleep 6
				st1=$(r 'sh /root/tp/router.sh stats' 2>/dev/null)
				log "$LABEL connrate-$1 IPv$fam $rate/s connection log: before $st0 | after $st1"
			fi
			smp=$(cat "$OUT/.sample")
			printf '%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s	%s
' "$LABEL" "$1" "$fam" "$rate" 				"$(field "$res" sent)" "$(field "$res" answered)" "$(field "$res" answered-pct)" "$(field "$res" setup-us-p50)" "$(field "$res" setup-us-p90)" 				"$(field "$res" setup-us-p99)" "$(field "$res" setup-us-p999)" "$(field "$res" setup-us-max)" "$(field "$res" rsts)" "$(field "$res" rx-drops)" 				"$(field "$smp" busy)" "$(field "$smp" softirq)" "$(field "$smp" max1)" "$(field "$smp" core)" "$(field "$smp" helper)" "$(field "$smp" logd)" "${COMMIT_S:-}" >>"$CRT"
			log "$LABEL connrate-$1 IPv$fam $rate/s: $res | router $smp"
		done
		# A case whose fillers drop: SYNs to a filler's port must get no answer, and the test's own
		# port, the positive control, must, through the same rules (a rule map's first match, A-769)
		case "$1" in *fdrop*)
			local deny allow
			deny=$(c "FLOOD_RX=1 /root/tp/flood eth1 $mac $fam syn $src $dst 10005 2 1 $bits 500" 2>&1 | tail -1)
			allow=$(c "FLOOD_RX=1 /root/tp/flood eth1 $mac $fam syn $src $dst 5201 2 1 $bits 500" 2>&1 | tail -1)
			if [ "$(field "$deny" answered)" = 0 ] && [ "$(field "$allow" answered-pct)" = 100.00 ]; then
				log "$1 IPv$fam: check ok, a filler's port got no answers and the test's every one"
			else
				log "$1 IPv$fam: check FAILED: filler port $deny | test port $allow"
			fi
			;;
		esac
	done
}

# scale <case>: connrate, then small packets on the same commit
scale() {
	connrate "$1" || return 1
	SKIP_CONFIGURE=1 small "$1"
}

# kshape <shape> <n>: the kernel's cost per rule, no core: kshape.sh loads a ruleset of its own
kshape() {
	s "sh /root/tp/peer.sh server routes on" | tee -a "$OUT/run.log"
	r 'sh /root/tp/router.sh kernel' | tee -a "$OUT/run.log"
	local ready
	ready=$(r "sh /root/tp/kshape.sh $1 $2" 2>&1)
	printf '%s\n' "$ready" | tee -a "$OUT/run.log"
	case "$ready" in *"ready: kshape"*) ;; *) log "kshape $1 $2: FAILED to load, nothing measured"; return 1 ;; esac
	c "ping -c 2 -W 2 $SRV4 >/dev/null && ping -c 2 -W 2 $SRV6 >/dev/null" || log "WARN: kshape: the server doesn't answer ping"
	EXPECT="ct>0 nat=0 offload=0"
	SKIP_CONFIGURE=1 connrate "kshape-$1-$2"
	[ "${KSMALL:-1}" = 1 ] && SKIP_CONFIGURE=1 small "kshape-$1-$2"
}

teardown() {
	r 'sh /root/tp/router.sh stop; sh /root/tp/router.sh deadman-off' | tee -a "$OUT/run.log"
	r '[ -f /root/tp/http.pid ] && kill "$(cat /root/tp/http.pid)" 2>/dev/null; rm -f /root/tp/http.pid; echo "list server stopped"' | tee -a "$OUT/run.log"
	c 'sh /root/tp/peer.sh client down' | tee -a "$OUT/run.log"
	s 'sh /root/tp/peer.sh server down' | tee -a "$OUT/run.log"
}

while [ $# -gt 0 ]; do
	case "$1" in
	setup) setup ;;
	configure) configure "$2"; shift ;;
	pair) pair ;;
	case) run_case "$2"; shift ;;
	small) small "$2"; shift ;;
	connflood) connflood "$2"; shift ;;
	connrate) connrate "$2"; shift ;;
	scale) scale "$2"; shift ;;
	kshape) kshape "$2" "$3"; shift 2 ;;
	dropflood) dropflood "$2"; shift ;;
	nic-offloads) nic_offloads "$2"; shift ;;
	summary) summary ;;
	teardown) teardown ;;
	*) echo "unknown command $1"; exit 2 ;;
	esac
	shift
done

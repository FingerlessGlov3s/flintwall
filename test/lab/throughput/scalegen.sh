#!/bin/sh
# The scaling cases' configuration (step 12 of docs/design/throughput-baseline.md): prints a flint
# fragment for a case named by words joined with "+", which run.sh puts after base.flint and before
# clients.flint. The test's own traffic is TCP to the server's port 5201 (the connection floods) and
# UDP to port 9 (pktgen), both families, from LAN to WAN; one rule, "hit", accepts both, and every
# other rule is filler that the test's traffic must walk past and never match.
#   scalegen.sh <word>[+<word>...]
# Words (any order; unknown words are an error):
#   n<N>          N filler rules on LAN to WAN, each its own TCP port from 10000 (default 0)
#   fdrop         the fillers drop instead of accept
#   first|mid|last|default
#                 where "hit" sits among the fillers (last by default); default: no hit rule, the
#                 pair's default-action is accept
#   list          the fillers as one rule with N ports, not N rules
#   svc           each filler names a service of its own (a set per rule) instead of a port
#   log           log=yes on every rule (filler and hit), at the default log rate
#   nolog         connection-log=no
#   nocount       counters=no on every rule
#   nat<N>        N source-NAT rules on WAN out, the test's (masquerade, both families) last; the others
#                 match sources the test never uses
#   natrandom     the test's masquerade with static-port=no (random source ports)
#   dnat<N>       N dest-NAT rules on WAN in for addresses the test never uses (cost on every first packet)
#   mangle<N>     N mangle rows in forward (change-dscp), none matching the test's traffic
#   zones<N>      N more zones (on interfaces that aren't there) with a policy for every pair among them
#                 and to and from LAN and WAN
#   ifset<N>      N more interface names on the LAN zone (that aren't there)
#   set<N>        an alias of N host addresses per family the test never uses, dropped ahead of hit
#   geo-block     a geoip alias of FR,GB dropped ahead of hit (dst-alias)
#   geo-allow     hit narrowed to dst-alias of a geoip alias of NL,DE (the server's countries)
#   asn-block     a bgp-asn alias of 20 AS numbers the server isn't in, dropped ahead of hit
#   realistic     a mixed rule base: bogons and a blocklist dropped, a dozen service rules, then
#                 geo-block, asn-block and geo-allow, as an operator might write it
#   limit         hit has limit=1000000/second (a rate-limit rule, on every new packet)
#   offload       flow-offload=software, offload=yes on LAN to WAN
#   stateless     LAN to WAN and WAN to LAN tracking=stateless, accept by default
#   prt<N>        N policy routing rules ahead of main, for sources the test never uses
#   ct<N>         conntrack max-entries N, buckets N/4 (at most 1048576)
#   close1        conntrack's TCP close timeout 1 s, so the flood's closing connections don't fill the
#                 NAT's source ports toward the one test destination
#   realbox       nothing here: run.sh adds conf/realbox.flint (DHCP, DNS, HA beside the firewall)
#   fwd<N>        N port forwards a family (scaling round 2): dest-nat rows on WAN in, each with its
#                 companion accept, TCP 20000+i on the router's WAN address to 30000+i on one of the
#                 many clients (203.0.113.1+i%250, 2001:db8:c::1+i), which fwdcheck.py answers on
#   pmap<N>       the same N forwards as one port map's entries (IPv4), and N IPv6 pinholes on
#                 2001:db8:c::1+i port 30000+i, with its one dest-nat row and one rule
#   srclim<N>     source-connection-limit=N on LAN to WAN (A-821); srclimoff sets it off
#   srclimp4-<n>, srclimp6-<n>
#                 that limit's IPv4 and IPv6 source prefix
#   srcrate<N>s<B>, srcrate<N>m<B>, srcrateoff
#                 source-connection-rate=N/second:B (or N/minute:B) on LAN to WAN (A-835), or off
#   srcratep4-<n>, srcratep6-<n>
#                 that rate's IPv4 and IPv6 source prefix
#   self<what>    a WAN to self row, for the floods aimed at the box (scaling round 2b): selfoff with
#                 the count and rate off, selflim<N> and selfrate<N>s<B> to set them; with none of
#                 these WAN to self has no row and gets the WAN defaults
#   dns           DNS from LAN to WAN and to self accepted, and the box's resolver on, forwarding to
#                 the server's 198.51.100.53 (scale2b.sh dnsburst; the core needs NODHCP=0 for its resolver)
#   est<N>        conntrack's tcp-established-timeout N seconds, for the long-lived flows (round 2b)
#   strict        loose-tcp-tracking=no: an expired connection's next packet isn't picked up mid-stream
#   wanroute      a route to 2001:db8:b:1::/64 through the server, an IPv6 source in another /64 than
#                 the server's own (the floods at the box's other-source probe)
#   selfssh       a rule on WAN to self accepting SSH, as a box that offers it on its WAN might
#   fragok        a rule on LAN to WAN accepting UDP 7000 and TCP 7001, the fragment cases' allowed
#                 ports (their denied ones, 7100 and 7101, fall to the pair's default drop)
#   hold          a rule on LAN to WAN accepting TCP 5301-5309, hold.c's ports and a port the server
#                 drops (5309, for entries that stay unanswered), after hit (scaling round 2)
#   pmtu          a rule on LAN to WAN accepting TCP 7400, pmtu.py's port (round 2, part C)
#   clamp<v>      mss-clamp=<v> (pmtu, or a number) on the WAN's own interface, a WANKIND row
#                 (wireguard, pppoe-client or l2tp-client) named WANIF
#   shape<N>      a CAKE shaper of N Mbit/s on WANIF's egress; shapelower puts it on the device beneath
#                 (attach-to-lower=yes)
#   ftlist        flow-offload-devices=eth1,eth2, a list rather than auto (for E-FW-13)
#   jumbo         eth2 at MTU 1508, so a PPPoE session on it can be 1500 (RFC 4638)
set -eu
# The WAN's interface, which NAT, forwards and port maps name: eth2, or a tunnel's or PPP session's
# (scaling round 2, part C)
WANIF=${WANIF:-eth2}
# biglist <n>: the blocklist's entries, one a line: n on IPv6, and on IPv4 n up to 65,536
biglist() {
	awk -v n="$1" 'BEGIN { for (i = 0; i < n; i++) {
		# IPv4: every other address of 198.18.0.0/15, so none are next to each other (an alias merges
		# neighbours), which is 65,536 at most; IPv6: every fourth of 2001:db8:f::/64, a /128 and a /127 in turn
		if (i < 65536) { a = 2 * i; printf "198.%d.%d.%d/32\n", 18 + int(a / 65536), int(a / 256) % 256, a % 256 }
		a = 4 * i; printf "2001:db8:f::%x:%x/%d\n", int(a / 65536), a % 65536, (i % 2 ? 127 : 128) } }'
}
if [ "${1:-}" = --set-file ]; then biglist "$2"; exit 0; fi
close1= natrandom= n=0 fdrop= pos=last list= svc= log= nolog= nocount= nat=0 dnat=0 mangle=0 zones=0 ifset=0 set=0
gblock= gallow= asn= realistic= limit= offload= stateless= prt=0 ct=0 hold= fwd=0 pmap=0 srclim= srclimp4= srclimp6=
srcrate= srcratep4= srcratep6= self= selflim= selfrate= fragok= selfssh= wanroute= est= strict= dns=
pmtu= clamp= shape= shapelower= ftlist= jumbo=
# ratew <N>s<B> | <N>m<B> | off: a rate word's setting, N/second:B or N/minute:B, or none
ratew() {
	case "$1" in
	off) echo none ;;
	*s*) echo "${1%%s*}/second:${1#*s}" ;;
	*m*) echo "${1%%m*}/minute:${1#*m}" ;;
	esac
}
for w in $(echo "$1" | tr '+' ' '); do
	case "$w" in
	n[0-9]*) n=${w#n} ;;
	fdrop) fdrop=1 ;;
	first | mid | last | default) pos=$w ;;
	list) list=1 ;;
	svc) svc=1 ;;
	log) log=1 ;;
	nolog) nolog=1 ;;
	nocount) nocount=1 ;;
	natrandom) natrandom=1 ;;
	nat[0-9]*) nat=${w#nat} ;;
	dnat[0-9]*) dnat=${w#dnat} ;;
	mangle[0-9]*) mangle=${w#mangle} ;;
	zones[0-9]*) zones=${w#zones} ;;
	ifset[0-9]*) ifset=${w#ifset} ;;
	set[0-9]*) set=${w#set} ;;
	geo-block) gblock=1 ;;
	geo-allow) gallow=1 ;;
	asn-block) asn=1 ;;
	realistic) realistic=1 ;;
	limit) limit=1 ;;
	offload) offload=1 ;;
	stateless) stateless=1 ;;
	prt[0-9]*) prt=${w#prt} ;;
	ct[0-9]*) ct=${w#ct} ;;
	close1) close1=1 ;;
	realbox) ;; # run.sh adds conf/realbox.flint
	hold) hold=1 ;;
	srclim[0-9]*) srclim=${w#srclim} ;;
	srclimoff) srclim=none ;;
	srclimp4-[0-9]*) srclimp4=${w#srclimp4-} ;;
	srclimp6-[0-9]*) srclimp6=${w#srclimp6-} ;;
	srcrate[0-9]*[sm][0-9]* | srcrateoff) srcrate=$(ratew "${w#srcrate}") ;;
	srcratep4-[0-9]*) srcratep4=${w#srcratep4-} ;;
	srcratep6-[0-9]*) srcratep6=${w#srcratep6-} ;;
	selfoff) self=1 selflim=none selfrate=none ;;
	selflim[0-9]*) self=1 selflim=${w#selflim} ;;
	selflimoff) self=1 selflim=none ;;
	selfrate[0-9]*[sm][0-9]* | selfrateoff) self=1 selfrate=$(ratew "${w#selfrate}") ;;
	fragok) fragok=1 ;;
	selfssh) selfssh=1 ;;
	wanroute) wanroute=1 ;;
	est[0-9]*) est=${w#est} ;;
	dns) dns=1 ;;
	strict) strict=1 ;;
	fwd[0-9]*) fwd=${w#fwd} ;;
	pmtu) pmtu=1 ;;
	clamp*) clamp=${w#clamp} ;;
	shape[0-9]*) shape=${w#shape} ;;
	shapelower) shapelower=1 ;;
	ftlist) ftlist=1 ;;
	jumbo) jumbo=1 ;;
	pmap[0-9]*) pmap=${w#pmap} ;;
	*) echo "scalegen: unknown word $w" >&2; exit 2 ;;
	esac
done
extra=
[ -n "$log" ] && extra="$extra log=yes"
[ -n "$nocount" ] && extra="$extra counters=no"

if [ "$ifset" -gt 0 ]; then
	l=eth1
	i=0; while [ $i -lt "$ifset" ]; do l="$l,lx$i"; i=$((i + 1)); done
	echo "/firewall/zone set where name=LAN interfaces=$l"
fi

# Geo and AS aliases read the lab's database of documentation ranges (GEO_DIR in run.sh's setup)
if [ -n "$gblock" ] || [ -n "$gallow" ] || [ -n "$asn" ] || [ -n "$realistic" ]; then
	echo "/firewall/ip-database set provider=file file=/root/tp/country.mmdb asn-file=/root/tp/asn.mmdb"
fi

# The hit rule, and what's ahead of it that the realistic and set cases drop
hitmatch="protocol=tcp,udp dst-port=5201,9"
if [ -n "$gallow" ] || [ -n "$realistic" ]; then
	echo "/firewall/alias-list add name=geo-ok type=geoip geoip-country=NL,DE"
	hitmatch="$hitmatch dst-alias=geo-ok"
fi
[ -n "$limit" ] && hitmatch="$hitmatch limit=1000000/second"
ahead() {
	if [ "$set" -gt 0 ]; then
		# Addresses the test never uses, N per family: in 2001:db8:f::/48, and for IPv4, which has
		# too few documentation addresses for 100,000, in 198.18.0.0/15 (benchmarking, never routed
		# here). Every other one is a /32 or /128 and every other a range of two, so the set holds
		# intervals as a real blocklist's does. Up to 4,096 entries (2,048 a family) are the alias's
		# own; more come as a blocklist does, by URL (url-refresh, from the router's loopback, which
		# run.sh serves from bigset.txt).
		if [ "$set" -le 2048 ]; then
			biglist "$set" | paste -sd, - | sed 's|^|/firewall/alias-list add name=big type=network entries=|'
		else
			echo "/firewall/alias-list add name=big type=url-refresh url=http://127.0.0.1:8099/bigset.txt allow-http=yes max-entries=1000000"
		fi
		echo "/firewall/rule add name=blocklist from=LAN to=WAN dst-alias=big action=drop$extra"
	fi
	if [ -n "$gblock" ] || [ -n "$realistic" ]; then
		echo "/firewall/alias-list add name=geo-bad type=geoip geoip-country=FR,GB"
		echo "/firewall/rule add name=geo-block from=LAN to=WAN dst-alias=geo-bad action=drop$extra"
	fi
	if [ -n "$asn" ] || [ -n "$realistic" ]; then
		a=$(awk 'BEGIN { for (i = 0; i < 20; i++) { if (i) printf ","; printf "%d", 64600 + i } }')
		echo "/firewall/alias-list add name=asn-bad type=bgp-asn asn=$a"
		echo "/firewall/rule add name=asn-block from=LAN to=WAN dst-alias=asn-bad action=reject$extra"
	fi
}
hit() { echo "/firewall/rule add name=hit from=LAN to=WAN $hitmatch$extra"; }

if [ -n "$realistic" ]; then
	echo "/firewall/alias-list add name=bogons type=network entries=0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.0.0.0/24,192.168.0.0/16,198.18.0.0/15,224.0.0.0/4,240.0.0.0/4,::/128,::1/128,::ffff:0:0/96,100::/64,2001:10::/28,fc00::/7,fe80::/10,ff00::/8"
	echo "/firewall/alias-list add name=admins type=network entries=192.0.2.16/28,2001:db8:a:0:10::/80"
	echo "/firewall/rule add name=lan-bogons from=LAN to=WAN dst-alias=bogons action=drop$extra"
	echo "/firewall/rule add name=lan-no-smtp from=LAN to=WAN dst-service=smtp action=reject reject-with=tcp-reset protocol=tcp$extra"
	for s in web dns,dot ntp submission,smtps,imaps wireguard,openvpn,ipsec-ike ping http-alt,https-alt; do
		echo "/firewall/rule add name=svc-$(echo "$s" | tr ',' '-') from=LAN to=WAN dst-service=$s$extra"
	done
	echo "/firewall/rule add name=admin-ssh from=LAN to=WAN dst-service=ssh,rdp src-alias=admins$extra"
fi

# Fillers, with hit among them
filler() {
	if [ -n "$svc" ]; then
		echo "/firewall/service-list add name=s$1 protocol=tcp dst-port=$((10000 + $1))"
		echo "/firewall/rule add name=f$1 from=LAN to=WAN dst-service=s$1$([ -n "$fdrop" ] && echo ' action=drop')$extra"
	else
		echo "/firewall/rule add name=f$1 from=LAN to=WAN protocol=tcp dst-port=$((10000 + $1))$([ -n "$fdrop" ] && echo ' action=drop')$extra"
	fi
}
if [ -n "$list" ] && [ "$n" -gt 0 ]; then
	ports=$(awk -v n="$n" 'BEGIN { for (i = 0; i < n; i++) { if (i) printf ","; printf "%d", 10000 + i } }')
	[ "$pos" = first ] && { ahead; hit; }
	echo "/firewall/rule add name=flist from=LAN to=WAN protocol=tcp dst-port=$ports$([ -n "$fdrop" ] && echo ' action=drop')$extra"
	[ "$pos" = last ] || [ "$pos" = mid ] && { ahead; hit; }
else
	[ "$pos" = first ] && { ahead; hit; }
	i=0
	while [ $i -lt "$n" ]; do
		[ "$pos" = mid ] && [ $i -eq $((n / 2)) ] && { ahead; hit; }
		filler $i
		i=$((i + 1))
	done
	[ "$pos" = last ] || { [ "$pos" = mid ] && [ "$n" -eq 0 ]; } && { ahead; hit; }
fi
[ -n "$hold" ] && echo "/firewall/rule add name=hold from=LAN to=WAN protocol=tcp dst-port=5301-5309"
# Ping, for the neighbours to be learned before anything is timed: after hit, so the test's own
# traffic never walks it
[ -n "$realistic" ] || echo "/firewall/rule add name=ping from=LAN to=WAN dst-service=ping" # realistic has its own
lw="default-action=drop" wl="default-action=drop log-default=yes"
[ "$pos" = default ] && lw="default-action=accept"
[ -n "$stateless" ] && lw="default-action=accept tracking=stateless" wl="default-action=accept tracking=stateless"
[ -n "$offload" ] && lw="$lw offload=yes" && echo "/firewall/settings set flow-offload=software"
[ -n "$srclim" ] && lw="$lw source-connection-limit=$srclim"
[ -n "$srclimp4" ] && lw="$lw source-connection-limit-ipv4-prefix=$srclimp4"
[ -n "$srclimp6" ] && lw="$lw source-connection-limit-ipv6-prefix=$srclimp6"
[ -n "$srcrate" ] && lw="$lw source-connection-rate=$srcrate"
[ -n "$srcratep4" ] && lw="$lw source-connection-rate-ipv4-prefix=$srcratep4"
[ -n "$srcratep6" ] && lw="$lw source-connection-rate-ipv6-prefix=$srcratep6"
[ -n "$wanroute" ] && echo "/ipv6/route add dst-address=2001:db8:b:1::/64 gateway=2001:db8:b::2"
[ -n "$selfssh" ] && echo "/firewall/rule add name=selfssh from=WAN to=self dst-service=ssh"
[ -n "$fragok" ] && echo "/firewall/rule add name=fragok from=LAN to=WAN protocol=udp,tcp dst-port=7000,7001"
[ -n "$pmtu" ] && echo "/firewall/rule add name=pmtu from=LAN to=WAN protocol=tcp dst-port=7400"
[ -n "$clamp" ] && echo "/interface/${WANKIND:?clamp needs WANKIND} set where name=$WANIF mss-clamp=$clamp"
[ -n "$shape" ] && echo "/queue/shaper add interface=$WANIF direction=egress bandwidth=${shape}M$([ -n "$shapelower" ] && echo ' attach-to-lower=yes')"
[ -n "$ftlist" ] && echo "/firewall/settings set flow-offload-devices=eth1,eth2"
[ -n "$jumbo" ] && echo "/interface/ethernet set where default-name=eth2 mtu=1508"
if [ -n "$self" ]; then
	sw="default-action=drop"
	[ -n "$selflim" ] && sw="$sw source-connection-limit=$selflim"
	[ -n "$selfrate" ] && sw="$sw source-connection-rate=$selfrate"
	echo "/firewall/policy add from=WAN to=self $sw"
fi
echo "/firewall/policy add from=LAN to=WAN $lw"
echo "/firewall/policy add from=WAN to=LAN $wl"
[ -n "$nolog" ] && echo "/firewall/settings set connection-log=no"

# NAT: the others for sources the test never uses, then the test's masquerade
if [ "$nat" -gt 0 ]; then
	i=1
	while [ $i -lt "$nat" ]; do
		echo "/firewall/nat add name=sn$i action=source-nat family=ipv4 out-interface=$WANIF src-address=198.$((18 + i / 256)).$((i % 256)).0/24 to-addresses=198.51.100.1"
		i=$((i + 1))
	done
	echo "/firewall/nat add name=masq action=masquerade family=both out-interface=$WANIF$([ -n "$natrandom" ] && echo ' static-port=no')"
fi
i=0
while [ $i -lt "$dnat" ]; do
	echo "/firewall/nat add name=dn$i action=dest-nat family=ipv4 in-interface=$WANIF protocol=tcp dst-port=$((20000 + i)) to-addresses=192.0.2.200"
	i=$((i + 1))
done
# Port forwards: the target's IPv4 address cycles through 250 of the many clients, its IPv6 one is
# its own; each port is its own, so a wrong mapping is seen in what answers
i=0
while [ $i -lt "$fwd" ]; do
	echo "/firewall/nat add name=fw4-$i action=dest-nat family=ipv4 in-interface=$WANIF protocol=tcp dst-port=$((20000 + i)) to-addresses=203.0.113.$((1 + i % 250)) to-ports=$((30000 + i)) companion-accept=yes companion-from=WAN companion-to=LAN"
	echo "/firewall/nat add name=fw6-$i action=dest-nat family=ipv6 in-interface=$WANIF protocol=tcp dst-port=$((20000 + i)) to-addresses=2001:db8:c::$(printf %x $((1 + i))) to-ports=$((30000 + i)) companion-accept=yes companion-from=WAN companion-to=LAN"
	i=$((i + 1))
done
if [ "$pmap" -gt 0 ]; then
	echo "/firewall/port-map add name=fwds"
	i=0
	while [ $i -lt "$pmap" ]; do
		echo "/firewall/port-map/entry add map=fwds protocol=tcp external-port=$((20000 + i)) to-address=203.0.113.$((1 + i % 250)) to-port=$((30000 + i))"
		echo "/firewall/port-map/entry add map=fwds protocol=tcp external-port=$((30000 + i)) to-address=2001:db8:c::$(printf %x $((1 + i)))"
		i=$((i + 1))
	done
	echo "/firewall/nat add name=pmap action=dest-nat family=ipv4 in-interface=$WANIF port-map=fwds"
	echo "/firewall/rule add name=pmap from=WAN to=LAN port-map=fwds"
fi
i=0
while [ $i -lt "$mangle" ]; do
	echo "/firewall/mangle add name=m$i chain=forward action=change-dscp new-dscp=af11 protocol=tcp dst-port=$((30000 + i))"
	i=$((i + 1))
done
if [ "$zones" -gt 0 ]; then
	i=0
	while [ $i -lt "$zones" ]; do echo "/firewall/zone add name=Z$i interfaces=zx$i"; i=$((i + 1)); done
	# A policy for every pair among them and to and from LAN and WAN (the test's own two exist)
	for a in $(i=0; while [ $i -lt "$zones" ]; do echo Z$i; i=$((i + 1)); done) LAN WAN; do
		for b in $(i=0; while [ $i -lt "$zones" ]; do echo Z$i; i=$((i + 1)); done) LAN WAN; do
			case "$a/$b" in LAN/WAN | WAN/LAN) continue ;; esac
			echo "/firewall/policy add from=$a to=$b default-action=drop"
		done
	done
fi
if [ "$prt" -gt 0 ]; then
	echo "/routing/table add name=alt"
	echo "/ip/route add dst-address=0.0.0.0/0 gateway=198.51.100.2 routing-table=alt"
	i=0
	while [ $i -lt "$prt" ]; do
		echo "/routing/rule add src-address=198.$((18 + i / 256)).$((i % 256)).0/24 table=alt"
		echo "/routing/rule add src-address=2001:db8:e:$(printf %x $i)::/64 table=alt"
		i=$((i + 1))
	done
fi
if [ -n "$dns" ]; then
	echo "/firewall/rule add name=dns from=LAN to=WAN dst-service=dns"
	echo "/firewall/rule add name=selfdns from=LAN to=self dst-service=dns"
	# The resolver answers clients only on listen-address, and only those /ip/dns/access allows
	echo "/ip/dns set disabled=no servers=198.51.100.53 listen-address=192.0.2.1,2001:db8:a::1 dnssec=no"
	echo "/ip/dns/access add src-type=prefix prefix=192.0.2.0/24 action=allow"
	echo "/ip/dns/access add src-type=prefix prefix=2001:db8:a::/64 action=allow"
fi
[ -n "$est" ] && echo "/firewall/conntrack set tcp-established-timeout=$est"
[ -n "$strict" ] && echo "/firewall/conntrack set loose-tcp-tracking=no"
[ -n "$close1" ] && echo "/firewall/conntrack set tcp-close-timeout=1"
if [ "$ct" -gt 0 ]; then
	b=$((ct / 4)); [ $b -gt 1048576 ] && b=1048576
	echo "/firewall/conntrack set max-entries=$ct buckets=$b"
fi
exit 0

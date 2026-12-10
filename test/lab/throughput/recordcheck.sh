#!/bin/sh
# The connection records a `connflood rules-geo` run wrote, checked against what the flood and the
# lab's IP database mean, and nothing either connection log says (A-765): every connection-start
# record names lan-iperf, LAN to WAN, TCP, no NAT, eth1 to eth2, the server's port, and the country,
# AS and organisation the generated database gives its source and destination (mmgen: country
# GB FR NL DE SE NO IE ES by the /32's last byte or the /48's index, AS 64512 plus it, "Example
# Network <n>"). Runs on the router, synchronously and while nothing is measured: BusyBox awk takes
# minutes over a flood's millions of lines, so the fields are checked on every 20th line, and the
# events counted on all of them. Prints one line per family and the records by event, and writes
# each line layout, values blanked, with its count, to /root/tp/recordsig-<label>.txt, to compare
# the two logs' lines.
#   recordcheck.sh <label>
set -u
F=$(ls /root/tp/fwroot/firewall/connlog/connection*.jsonl 2>/dev/null)
for e in connection-start connection-end connection-denied messages-lost; do
	printf 'records-check all lines: %s=%s\n' "$e" "$(cat $F | grep -c "\"event\":\"$e\"")"
done
cat $F | awk 'NR % 20 == 1' | awk -v sig="/root/tp/recordsig-$1.txt" '
function f(k) {
	if (match($0, "\"" k "\":\"[^\"]*\"")) return substr($0, RSTART + length(k) + 4, RLENGTH - length(k) - 5)
	return ""
}
BEGIN { split("GB FR NL DE SE NO IE ES", codes, " ") }
{
	ev = f("event")
	s = $0; gsub(/:"[^"]*"/, ":S", s); gsub(/:[0-9]+/, ":N", s); gsub(/:true/, ":B", s); sigs[s]++
	if (ev != "connection-start") next
	# The flood only: the management port has connections of its own
	if (f("dst") !~ /:5201$/) { others++; next }
	src = f("src")
	fam = substr(src, 1, 1) == "[" ? 6 : 4
	starts[fam]++
	if (fam == 4) {
		split(src, a, ":"); split(a[1], o, "."); i = o[4] + 0
		ec = codes[i % 8 + 1]; eas = "AS" (64512 + i); eorg = "Example Network " i
		edst = "198.51.100.2:5201"; edc = "NL"; edas = "AS64514"; edorg = "Example Network 2"
	} else {
		ec = "SE"; eas = "AS64524"; eorg = "Example Network 12"
		edst = "[2001:db8:b::2]:5201"; edc = "DE"; edas = "AS64523"; edorg = "Example Network 11"
	}
	bad = ""
	if (f("rule") != "lan-iperf") bad = bad " rule"
	if (f("from-zone") != "LAN" || f("to-zone") != "WAN") bad = bad " zones"
	if (f("protocol") != "tcp" || f("nat") != "none" || f("verdict") != "accepted") bad = bad " protocol/nat/verdict"
	if (f("in-interface") != "eth1" || f("out-interface") != "eth2") bad = bad " interfaces"
	if (f("dst") != edst) bad = bad " dst"
	if (f("src-country") != ec || f("src-as") != eas || f("src-org") != eorg) bad = bad " src-geo"
	if (f("dst-country") != edc || f("dst-as") != edas || f("dst-org") != edorg) bad = bad " dst-geo"
	if (f("connection-id") == "" || f("time") == "") bad = bad " id/time"
	if (bad != "") { wrong[fam]++; if (shown++ < 3) print "WRONG" bad ": " $0 }
}
END {
	for (fam = 4; fam <= 6; fam += 2) printf "records-check IPv%d, every 20th line: connection-start=%d wrong=%d\n", fam, starts[fam], wrong[fam]
	printf "records-check: %d sampled on the management port\n", others
	for (s in sigs) printf "%d %s\n", sigs[s], s > sig
}'

#!/bin/sh
# The kernel's own cost per rule, apart from the shape Flintwall writes (step 12 of the baseline): a
# hand-written table on the router, no core, with n filler rules the test's traffic walks past and one
# that accepts it (TCP 5201 and UDP 9, both families). Runs on the router after `router.sh kernel`.
#   kshape.sh <shape> <n>
# Shapes:
#   plain    n lines "meta l4proto tcp th dport P accept", then the hit
#   fw       each rule as Flintwall wrote it before A-767: a record line ahead of the verdict line,
#            "ct state new ct status ! confirmed <match> log group 65534" then "<match> counter accept"
#   fwchain  each rule as one line, "<match> goto" a chain of its own that holds the record line and
#            the verdict (A-767's shape)
#   set      the n ports in one set: "meta l4proto tcp th dport @ports accept", then the hit
#   vmap     one verdict map on "meta l4proto . th dport", each port and the hit's to a chain of its own
# Every shape has the same head: established and related accepted, invalid dropped, as a pair has.
# With "+empty" after the shape (such as plain+empty), the table also has the empty base chains a
# Flintwall table with no mangle or NAT rows has on the forwarding path: filter chains at raw and
# mangle priority on prerouting, forward and postrouting, and nat chains on prerouting and
# postrouting, which bring the kernel's NAT in for every new connection; "+emptyf" the filter ones
# alone, "+emptynat" the nat ones alone.
set -eu
shape=${1%%+*} n=$2
empty= emptyf= emptyn=
case "$1" in *+empty) emptyf=1 emptyn=1 ;; *+emptyf) emptyf=1 ;; *+emptynat) emptyn=1 ;; esac
f=/tmp/kshape.nft
{
	echo "table inet ks {"
	echo "  set ports { type inet_service; }"
	echo "  map vm { type inet_proto . inet_service : verdict; }"
	i=0
	while [ $i -le "$n" ]; do echo "  counter c$i { }"; i=$((i + 1)); done
	if [ "$shape" = fwchain ] || [ "$shape" = vmap ]; then
		i=0
		while [ $i -le "$n" ]; do
			echo "  chain r$i {"
			echo "    ct state new ct status ! confirmed log group 65534 prefix \"r$i\""
			echo "    counter name c$i accept"
			echo "  }"
			i=$((i + 1))
		done
	fi
	if [ -n "$emptyf" ]; then
		echo "  chain raw_pre { type filter hook prerouting priority raw; }"
		echo "  chain mangle_pre { type filter hook prerouting priority mangle; }"
		echo "  chain mangle_fwd { type filter hook forward priority mangle; }"
		echo "  chain mangle_post { type filter hook postrouting priority mangle; }"
	fi
	if [ -n "$emptyn" ]; then
		echo "  chain nat_pre { type nat hook prerouting priority dstnat; }"
		echo "  chain nat_post { type nat hook postrouting priority srcnat; }"
	fi
	echo "  chain pass {"
	echo "    type filter hook forward priority filter; policy drop;"
	echo "    ct state established,related accept"
	echo "    ct state invalid drop"
	hit="meta l4proto { tcp, udp } th dport { 5201, 9 }"
	case "$shape" in
	plain)
		i=1; while [ $i -le "$n" ]; do echo "    meta l4proto tcp th dport $((10000 + i)) accept"; i=$((i + 1)); done
		echo "    $hit accept" ;;
	fw)
		i=1
		while [ $i -le "$n" ]; do
			echo "    ct state new ct status ! confirmed meta l4proto tcp th dport $((10000 + i)) log group 65534 prefix \"r$i\""
			echo "    meta l4proto tcp th dport $((10000 + i)) counter name c$i accept"
			i=$((i + 1))
		done
		echo "    ct state new ct status ! confirmed $hit log group 65534 prefix \"r0\""
		echo "    $hit counter name c0 accept" ;;
	fwchain)
		i=1; while [ $i -le "$n" ]; do echo "    meta l4proto tcp th dport $((10000 + i)) goto r$i"; i=$((i + 1)); done
		echo "    $hit goto r0" ;;
	set)
		echo "    meta l4proto tcp th dport @ports accept"
		echo "    $hit accept" ;;
	vmap)
		echo "    meta l4proto . th dport vmap @vm" ;;
	*) echo "kshape: unknown shape $shape" >&2; exit 2 ;;
	esac
	echo "  }"
	echo "}"
	if [ "$shape" = set ]; then
		i=1; while [ $i -le "$n" ]; do echo "add element inet ks ports { $((10000 + i)) }"; i=$((i + 1)); done
	fi
	if [ "$shape" = vmap ]; then
		i=1; while [ $i -le "$n" ]; do echo "add element inet ks vm { tcp . $((10000 + i)) : goto r$i }"; i=$((i + 1)); done
		echo "add element inet ks vm { tcp . 5201 : goto r0, udp . 9 : goto r0 }"
	fi
} >"$f"
nft flush ruleset
nft -f "$f"
echo "ready: kshape $shape $n, $(nft list table inet ks | wc -l) lines"

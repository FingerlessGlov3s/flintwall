#!/bin/sh
# Tests for A-3077 and A-3078: the USB tethering drivers are in the image as core modules, loaded at every
# boot before the seal, in load order, and nothing blocks them.
#   sh test/image/tether-test.sh
set -u
here=$(cd "$(dirname "$0")/../.." && pwd)
fails=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; fails=$((fails + 1)); }

mods="usbnet cdc_ether rndis_host cdc_ncm ipheth"
for m in $mods; do
	if grep -v '^#' "$here/image/modules.allow" | awk -v m="$m" '$1 == m && $2 == "core" { f = 1 } END { exit !f }'; then
		ok "$m is on the allowlist, core"
	else bad "$m is on the allowlist, core"; fi
	grep -q "^install $m " "$here/image/overlay/etc/modprobe.d/flintwall.conf" && bad "nothing blocks $m" || ok "nothing blocks $m"
done
# fw-modules loads modules.core in its order, so each comes after what it needs
order=$(grep -v '^#' "$here/image/modules.allow" | awk '$2 == "core" && ($1 == "usbnet" || $1 == "cdc_ether" || $1 == "rndis_host" || $1 == "cdc_ncm" || $1 == "ipheth") { printf "%s ", $1 }')
[ "$order" = "usbnet cdc_ether rndis_host cdc_ncm ipheth " ] && ok "they are in load order" || bad "they are in load order: $order"
grep -q "modules.core" "$here/image/overlay/etc/init.d/fw-modules" && ok "fw-modules loads modules.core" || bad "fw-modules loads modules.core"
# Control: a module that loads only on request is not core.
grep -v '^#' "$here/image/modules.allow" | awk '$1 == "wireguard" && $2 == "core" { f = 1 } END { exit !f }' && bad "wireguard is not core (control)" || ok "wireguard is not core (control)"
echo "$fails failed"
[ "$fails" = 0 ]

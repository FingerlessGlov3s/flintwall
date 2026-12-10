#!/bin/sh
# Is upstream's release EFI enough, if the VM's i6300esb is the only watchdog? Only meaningful with a
# disk built from builder/make-zbm-upstream.sh instead of make-zbm-own.sh. That file holds the hook on
# the ESP (zbm.hookroot=), and has no lpc_ich, so the chipset's TCO timer can't get involved.
# Run on the Proxmox host, after 00-baseline.sh on such a disk.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start

echo "=== hang in sysinit"
fresh_box "upstream hang"
set_new_cmdline "fw.fault=hang-sysinit"
start_trial copy
serial_wait 'fault: hanging in sysinit' 90 >/dev/null || fail "never reached the hang"
serial_since | grep -E 'flintwall-zbm|fault:' | cut -c14-120
expect_revert 180
keep_evidence 03f-upstream-hang

echo
echo "=== healthy: commits"
fresh_box "upstream healthy"
start_trial copy
wait_root "$NEW" 60
sleep 10
[ "$(status_get bootfs)" = "$NEW" ] && pass "committed" || fail "not committed"
keep_evidence 03f-upstream-commit

echo
results

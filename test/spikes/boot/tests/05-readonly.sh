#!/bin/sh
# Question 5: what actually breaks on a read-only root? Starts every daemon the spec's image contains,
# one at a time, and collects what each complains about.
# Run on the Proxmox host, after 00-baseline.sh.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start
fresh_box "read-only audit"

echo "=== root is read-only, by every measure"
box 'grep " / " /proc/mounts; zfs get -H -o property,value,source readonly zroot/ROOT/fw-1.0.0; touch /x 2>&1; touch /etc/x 2>&1; touch /usr/x 2>&1; touch /var/x 2>&1'
[ "$(status_get root_opts)" = ro ] && pass "root mounted ro" || fail "root not ro"

echo
echo "=== the mounts that exist"
box "grep -E ' (/run|/tmp|/var/tmp|/config|/var/log|/var/lib/flintwall[^ ]*|/dev/shm) ' /proc/mounts | cut -d' ' -f1-4"

echo
echo "=== OpenRC's view after a normal boot, and every service state that isn't started or stopped"
box "rc-status -a 2>&1 | grep -vE 'started|stopped|Runlevel'; rc-status --crashed; echo crashed-list-end"

echo
echo "=== symlinks into writable places"
box 'ls -ld /var/run /var/lock /etc/resolv.conf /etc/mtab /tmp /var/tmp 2>&1'

echo
echo "=== each daemon on its default config"
for svc in chronyd dnsmasq unbound dhcpcd radvd snmpd crond; do
	echo "--- $svc"
	box "[ -e /etc/init.d/$svc ] || { echo 'no init script'; exit 0; }; : >/tmp/before; wc -l </var/log/messages >/tmp/before; timeout 20 rc-service $svc start 2>&1 | tail -6; sleep 2; rc-service $svc status 2>&1 | tail -1; tail -n +\$(( \$(cat /tmp/before) + 1 )) /var/log/messages | grep -iE 'read-only|denied|fail|error|fatal|cannot|unable' | cut -c1-150 | head -6; timeout 10 rc-service $svc stop >/dev/null 2>&1"
done

echo
echo "=== tools an operator would run"
box 'for c in "nft list ruleset" "tcpdump --version" "ip -br link" "ss -tln" "wg show" "conntrack -L" "smartctl --version" "ethtool --version" "zpool status -x" "zfs list -H -o name zroot" "efibootmgr" "dmesg"; do if $c >/dev/null 2>/tmp/e; then echo "ok   $c"; else echo "FAIL $c: $(head -1 /tmp/e)"; fi; done'

echo
echo "=== what a shell login writes"
box 'HOME=/root sh -c "echo x >> /root/.ash_history" 2>&1; ls -la /root | head -8'

echo
echo "=== directories under /var and /etc that daemons in the image own, which can't be written"
box 'ls -d /var/lib/* /var/cache/* /var/spool/* /var/empty 2>/dev/null; ls -ld /etc/ssh /etc/chrony /etc/unbound 2>/dev/null'

echo
echo "=== /run with noexec, as the spec's table says. OpenRC mounts it without"
box 'grep " /run " /proc/mounts | cut -d" " -f4; mount -o remount,noexec /run; grep " /run " /proc/mounts | cut -d" " -f4; rc-service sshd restart 2>&1 | tail -1; rc-status default | grep -E "sshd|fw-"; mount -o remount,exec /run'
wait_ssh 20 && pass "still reachable after sshd restart with /run noexec" || fail "lost SSH"

echo
echo "=== a clean reboot: what shutdown says"
serial_mark "clean reboot"
box reboot
sleep 3
expect_be "$OLD" 90
serial_since | grep -vE '^[0-9:.]+ \[ +[0-9]+\.[0-9]+\]' | sed -n '1,/BdsDxe/p' | cut -c14-120 | grep -iE 'fail|error|read-only|not|Unmount|Remount|\[ !! \]' | head -20
keep_evidence 05-reboot

results

#!/bin/sh
# Records what a trial boot looks like from the inside, while it runs: the only window to see why a
# trial fails, as the box reverts when it ends. Run on the Proxmox host, in the background, beside
# the test that arms the trial, from the OS tests' directory:
#
#   cd /root/flintwall-m1 && sh build-tests/capture-trial.sh > capture-trial.log 2>&1 &
#
# It waits up to WAIT seconds (default 3600) for the box to boot a pending boot environment, then
# reads it every 20 s until the box leaves it, and stops after one trial unless TRIALS says more.
cd "$(dirname "$0")/.." || exit 1
VM_READ_ONLY=1
. ./lib.sh
WAIT=${WAIT:-3600}
TRIALS=${TRIALS:-1}
seen=0
start=$(date +%s)
read_box() {
	box '
		echo "== $(date -u +%T) root $(awk "\$2 == \"/\" { print \$1 }" /proc/mounts), up $(cut -d" " -f1 /proc/uptime) s"
		echo "-- listening";  ss -ltnp 2>&1
		echo "-- services";   rc-status -a 2>&1 | grep -vE "^ *$"
		echo "-- processes";  ps -o pid,stat,args 2>&1 | grep -vE " (ps|sh|sort|grep|awk|tail)( |$)" | head -60
		echo "-- trial";      cat /var/lib/flintwall/update/trial.json 2>&1 | head -80
		echo "-- fw-update";  tail -n 40 /var/log/flintwall-update.log 2>&1
		echo "-- core";       tail -n 40 /var/log/flintwalld.log 2>&1
		echo "-- boot log";   tail -n 40 /var/log/flintwall-boot.log 2>&1
		echo "-- sshd";       grep -a sshd /var/log/messages 2>/dev/null | tail -n 10
		echo "-- watchdog";   for w in /sys/class/watchdog/*; do echo "$w $(cat $w/identity 2>/dev/null) $(cat $w/state 2>/dev/null) left $(cat $w/timeleft 2>/dev/null)"; done
		echo "-- modules sealed $(cat /proc/sys/kernel/modules_disabled)"
	' 2>&1
}
while [ $(($(date +%s) - start)) -lt "$WAIT" ]; do
	root=$(box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts" 2>/dev/null)
	state=$([ -n "$root" ] && box "zfs get -H -o value org.flintwall:trial $root" 2>/dev/null)
	if [ "$state" = pending ]; then
		echo "### a trial: $root, from $(date -u +%T)"
		while [ "$(box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts" 2>/dev/null)" = "$root" ]; do
			read_box
			sleep 20
		done
		echo "### left $root at $(date -u +%T)"
		echo "-- the serial console during it"
		grep -a -n 'flintwall\|sshd\|fw-update\|flintwalld\|Kernel panic\|watchdog' "$LOG" | tail -n 80
		seen=$((seen + 1))
		[ "$seen" -lt "$TRIALS" ] || exit 0
	fi
	sleep 5
done
echo "no trial seen in $WAIT s"

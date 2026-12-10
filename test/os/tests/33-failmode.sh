#!/bin/sh
# T-DISK-4 (A-1498): the only disk of a single-disk box is detached in the hypervisor while the box forwards
# traffic between two networks, with the pool's failmode continue and then wait. Forwarding is the kernel's
# and goes on whatever the pool does; what the core, the CLI and SSH do is recorded as found and decides
# A-1498's default. IPv4 and IPv6 are both forwarded: a host on the runner's side pings a host in a
# namespace on the far side, through the box.
#
# The box must also keep its memory and its kernel (A-2150): the kernel floods events when the pool loses
# its disk, and a zed with no limit queued them until the box was out of memory, when program text the
# pool could no longer give back killed init and panicked the kernel. The test reads zed's group and limit,
# and the box's available memory once a second through the loss.
#
# The box's second port, forwarding and firewall rules are set through its own CLI (box_forwarding).
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

BOX6=2001:db8:90::11
RUN6=2001:db8:90::1
FAR4=10.93.0.2
FAR6=2001:db8:93::2
pb() { box "$@"; }
far() { ip netns exec fwfar "$@"; }

setup_far() {
	ip -6 addr add $RUN6/64 dev vmbr90 nodad 2>/dev/null
	ip netns add fwfar
	ip link add fwfar0 type veth peer name fwfar1
	ip link set fwfar0 master vmbr902 up
	ip link set fwfar1 netns fwfar
	far ip link set lo up
	far ip link set fwfar1 up
	far ip addr add $FAR4/24 dev fwfar1
	far ip -6 addr add $FAR6/64 dev fwfar1 nodad
	far ip route add default via 10.93.0.1
	far ip -6 route add default via 2001:db8:93::1
	ip route add 10.93.0.0/24 via 10.90.0.11 2>/dev/null
	ip -6 route add 2001:db8:93::/64 via $BOX6 2>/dev/null
}
cleanup() {
	ip route del 10.93.0.0/24 2>/dev/null
	ip -6 route del 2001:db8:93::/64 2>/dev/null
	ip link del fwfar0 2>/dev/null
	ip netns del fwfar 2>/dev/null
	ip -6 addr del $RUN6/64 dev vmbr90 2>/dev/null
	true
}
trap 'cleanup; vm_unlock' EXIT
trap 'exit 1' INT TERM HUP

# The box's second port, forwarding and a firewall pair between its two zones, through its own CLI: the
# product's policy, not a hand-made hole, so what is forwarded is what a configured box forwards.
box_forwarding() {
	pb 'mid=$(flint get /firewall/zone | tr -d " ,\"" | grep -m1 "^id:" | cut -d: -f2)
flint add /interface/ethernet name=eth1 default-name=eth1 >/dev/null
flint set /ip/settings forward=yes >/dev/null
flint set /ipv6/settings forward=yes >/dev/null
flint add /ip/address address=10.93.0.1/24 interface=eth1 >/dev/null
flint add /ipv6/address address=2001:db8:93::1/64 interface=eth1 >/dev/null
fid=$(flint add /firewall/zone name=FAR interfaces=eth1 | tr -d " ,\"" | grep -m1 "^id:" | cut -d: -f2)
flint add /firewall/rule name=m2f from=$mid to=$fid action=accept >/dev/null
flint add /firewall/rule name=f2m from=$fid to=$mid action=accept >/dev/null
flint commit message=far acknowledge=all 2>&1 | tr -d " ,\"" | grep -m1 "^status:"'
}
# through <family>: the number of replies out of 20 pings, 0.2 s apart, from the runner to the far host
through() {
	if [ "$1" = 4 ]; then ping -c 20 -i 0.2 -W 1 $FAR4; else ping -6 -c 20 -i 0.2 -W 1 $FAR6; fi 2>&1 | sed -n 's/.* \([0-9]*\) received.*/\1/p'
}

# The box's available memory while its disk is gone (A-2150), written to the kernel log, and so to the
# serial log, once a second by a script that uses shell builtins alone once it runs: nothing that starts
# a program from the pool can be counted on then. Before zed had a limit, the kernel's flood of events
# on the lost pool took the box's memory down to tens of MB through zed, the program text the kernel
# dropped on the way could not be read back, init died of it and the kernel panicked.
start_memwatch() {
	pb 'cat >/run/fw33mem.sh' <<'EOS'
[ -p /run/fw33mem.fifo ] || mkfifo /run/fw33mem.fifo
exec 3<>/run/fw33mem.fifo
while :; do
	while read k v r; do case $k in MemAvailable:) a=$v ;; esac; done </proc/meminfo
	echo "<3>fw33mem: available ${a}kB" >/dev/kmsg
	read -t 1 x <&3
done
EOS
	pb 'nohup sh /run/fw33mem.sh >/dev/null 2>&1 </dev/null &'
}
# memwatch_low: the samples since the serial mark, and the lowest available memory among them, in MB
memwatch_low() {
	serial_since | sed -n 's/.*fw33mem: available \([0-9]*\)kB.*/\1/p' | awk 'NR == 1 || $1 < m { m = $1 } END { printf "%d %d\n", NR, m / 1024 }'
}

one_case() { # <mode>
	mode=$1
	note "failmode $mode"
	if [ "$mode" != continue ]; then
		pb "flint set /system/disk failmode=$mode; flint commit message=failmode" | tail -2
	fi
	check "the pool says failmode $mode" "$mode" "$(pb 'zpool get -H -o value failmode zroot')"
	[ -n "$FWD_DONE" ] || { check_has "the forwarding config is applied" "status:applied" "$(box_forwarding)"; FWD_DONE=1; sleep 3; }
	check "control, IPv4: the far host answers through the box before" 20 "$(through 4)"
	check "control, IPv6: the far host answers through the box before" 20 "$(through 6)"
	check "the TTL says it went through the box (IPv4)" 63 "$(ping -c 1 -W 1 $FAR4 | sed -n 's/.*ttl=\([0-9]*\).*/\1/p')"
	# zed in a control group of its own with a 64 MiB limit (A-2150), read from the box's kernel
	check "zed runs in its own control group" "0::/zed" "$(pb 'cat /proc/$(cat /run/zed.pid)/cgroup')"
	check "zed's memory limit is 64 MiB" 67108864 "$(pb 'cat /sys/fs/cgroup/zed/memory.max')"
	serial_mark "memory watch"
	start_memwatch
	sleep 4
	# shellcheck disable=SC2046
	set -- $(memwatch_low)
	# The watch's control: it is read from the serial log, and says what the box has before the loss
	if [ "${1:-0}" -ge 2 ] && [ "${2:-0}" -ge 1024 ]; then
		pass "control: the memory watch is read from the serial log ($1 samples, at least $2 MB available)"
	else
		fail "control: the memory watch isn't read from the serial log, or the box has little memory before the loss: '$*'"
	fi
	( ping -c 120 -i 0.5 -W 1 $FAR4 >/tmp/fw33-p4 2>&1 ) &
	P4=$!
	( ping -6 -c 120 -i 0.5 -W 1 $FAR6 >/tmp/fw33-p6 2>&1 ) &
	P6=$!
	sleep 3
	serial_mark
	qm set "$VMID" --delete scsi0 >/dev/null
	note "the disk is gone from the VM"
	sleep 20
	echo "kernel says: $(serial_since | grep -a -i 'i/o error\|suspend\|offline\|removed\|fail' | tail -5 | cut -c1-160)"
	wait $P4 $P6
	r4=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' /tmp/fw33-p4)
	r6=$(sed -n 's/.* \([0-9]*\) received.*/\1/p' /tmp/fw33-p6)
	echo "pings through the box over 60 s with the disk gone: IPv4 $r4/120, IPv6 $r6/120"
	[ "${r4:-0}" -ge 100 ] && pass "$mode: IPv4 forwarding went on with the disk gone ($r4/120)" || fail "$mode: IPv4 forwarding lost packets ($r4/120)"
	[ "${r6:-0}" -ge 100 ] && pass "$mode: IPv6 forwarding went on with the disk gone ($r6/120)" || fail "$mode: IPv6 forwarding lost packets ($r6/120)"
	# The box kept its memory and its kernel: a sample a second for the minute (a few may be lost on the
	# serial line), none below 1 GB of the 4, and no panic. Before the limit: 26 to 250 MB, and panics.
	# shellcheck disable=SC2046
	set -- $(memwatch_low)
	echo "memory with the disk gone: $1 samples, lowest available $2 MB"
	if [ "${1:-0}" -ge 40 ]; then
		pass "$mode: the box's memory was read through the loss ($1 samples)"
	else
		fail "$mode: the box's memory was read only $1 times in the minute: the watch, or the box, stopped"
	fi
	if [ "${2:-0}" -ge 1024 ]; then
		pass "$mode: the box kept its memory with the disk gone (at least $2 MB available)"
	else
		fail "$mode: the box ran low on memory with the disk gone ($2 MB available at the lowest)"
	fi
	check_hasnt "$mode: the kernel didn't panic" "Kernel panic" "$(serial_since | grep -a 'Kernel panic' | head -2)"
	echo "zed, as found: $(serial_since | grep -a 'Killed process [0-9]* (zed)' | head -2 | cut -c1-160)"
	echo "--- found, failmode=$mode:"
	t0=$(date +%s)
	out=$(timeout 25 ssh $SSH_OPTS "root@$BOX" 'echo ssh-ok' 2>&1)
	echo "ssh as root: $out ($(($(date +%s) - t0)) s)"
	t0=$(date +%s)
	out=$(timeout 25 ssh $SSH_OPTS "root@$BOX" 'timeout 15 flint get /system/identity 2>&1 | head -3; echo rc=$?' 2>&1)
	echo "flint get: $out ($(($(date +%s) - t0)) s)"
	t0=$(date +%s)
	out=$(timeout 25 ssh $SSH_OPTS "root@$BOX" 'timeout 15 flint get /system/health 2>&1 | grep -o "\"id\": *\"[^\"]*\"" | tr "\n" " "; echo' 2>&1)
	echo "alarms: $out ($(($(date +%s) - t0)) s)"
	# DISK-GONE-SERIAL-LAB-1: the core folds the burst of ereports into one line and a count (A-2745). It is not
	# readable here: with the disk gone a new login and the CLI answer nothing within 15 s (as found above), the line is
	# not on the serial console, and the log service's memory is lost at the cold boot that follows. So it is a GAP, and
	# a line, if one ever comes through, is shown (DISK-FOLDLINE-LAB-1).
	fold=$(timeout 40 ssh $SSH_OPTS "root@$BOX" 'timeout 30 flint /log print where topic=disk 2>&1 | grep -a "events repeated" | tail -3' 2>&1)
	if [ -n "$fold" ]; then pass "$mode: the core logs a count of the folded ereports: $fold"; else gap "$mode: the ereport fold's count line could not be read with the disk gone (no CLI, nothing on the serial console): TestAFloodOfEreportsIsOneLineAndACount in internal/recon/disk reads that line from the core's own log on a flooded stand-in"; fi
	echo "pool: $(timeout 25 ssh $SSH_OPTS "root@$BOX" 'timeout 10 zpool status -x 2>&1 | head -4' 2>&1)"
	echo "serial log lines about the pool: $(serial_since | grep -a -i 'zfs\|zpool\|flintwall' | tail -6 | cut -c1-160)"
}

setup_far
note "a single-disk box with an IPv6 management address"
PASS_HASH=$(test_password_hash)
export PASS_HASH
LABEL=failmode install_and_boot "mgmt-ipv6=$BOX6/64" || results
DISK=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
echo "boot disk: $DISK"
[ -n "$DISK" ] || { fail "no boot disk in the VM config"; results; }
one_case continue
note "the disk back (the VM is stopped and the disk put back; the pool comes up as it was)"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do :; done
qm set "$VMID" --scsi0 "$DISK" >/dev/null
cold_boot "disk back"
wait_ssh 300 && pass "the box boots again with the disk back" || { fail "no SSH with the disk back"; results; }
wait_settled 120 # the core and the default runlevel come up after sshd; the next case needs the CLI
check "the pool is healthy again" ONLINE "$(pb 'zpool get -H -o value health zroot')"
one_case wait
note "the VM put back as it was found: the disk in its slot, for the tests that follow"
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
qm set "$VMID" --scsi0 "$DISK" >/dev/null
check_has "the boot disk is in the VM again" "scsi0:" "$(qm config "$VMID")"
cleanup
results

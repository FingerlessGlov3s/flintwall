#!/bin/sh
# Memory and CPU hotplug in a VM (A-103). With memory hotplug on, Proxmox gives 1 GiB fixed and the rest
# as memory devices, hotplugged even at boot, which the kernel leaves offline unless the command line
# says otherwise. The control is the same boot without memhp_default_state=online, which has to come up
# short. Each figure is read from the box's sysfs and /proc, and QEMU's own list of memory devices.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start
ensure_box

cfg() { qm config "$VMID" | sed -n "s/^$1: //p"; }
ORIG_MEM=$(cfg memory)
ORIG_HOTPLUG=$(cfg hotplug)
ORIG_NUMA=$(cfg numa)
ORIG_VCPUS=$(cfg vcpus)
CORES=$(cfg cores)
MEM=${ORIG_MEM:-4096}

# put <key> <value, or empty to remove it>
put() { if [ -n "$2" ]; then qm set "$VMID" "--$1" "$2" >/dev/null; else qm set "$VMID" --delete "$1" >/dev/null 2>&1; fi; }
restore() {
	power_off
	put hotplug "$ORIG_HOTPLUG"
	put numa "$ORIG_NUMA"
	put vcpus "$ORIG_VCPUS"
	put memory "$ORIG_MEM"
	cold_boot "back as it was"
	wait_ssh 120 && wait_settled
}
boot_up() {
	if wait_ssh 120 && wait_settled; then :; else
		fail "no SSH after $1"
		restore
		results
	fi
}
offline_blocks() { box 'n=0; for b in /sys/devices/system/memory/memory*/state; do grep -q "^online" $b || n=$((n+1)); done; echo $n'; }
memtotal_mib() { box "awk '/^MemTotal/ { print int(\$2 / 1024) }' /proc/meminfo"; }
dimms() { echo "info memory-devices" | qm monitor "$VMID" 2>/dev/null | grep -c 'Memory device'; }

note "memory and CPU hotplug on, $MEM MiB, 2 of $CORES vCPUs"
power_off
put hotplug disk,network,usb,memory,cpu
put numa 1
put vcpus 2
cold_boot "hotplug on"
boot_up "turning hotplug on"
n=$(dimms)
if [ "$n" -gt 0 ]; then pass "control: QEMU gave $n memory devices, past the first 1 GiB"; else fail "control: QEMU shows no memory devices, so this tests nothing"; fi
check_has "the command line has the option" memhp_default_state=online "$(box cat /proc/cmdline)"
check "new memory comes online by default" online "$(box cat /sys/devices/system/memory/auto_online_blocks)"
check "no memory block is offline" 0 "$(offline_blocks)"
total=$(memtotal_mib)
# ZFSBootMenu's kernel has the memory devices online, and kexec puts our kernel at the top of RAM,
# which is inside the last one. Our kernel can't add that device back around itself, so most of it
# is lost: measured, 464 MiB of a 512 MiB device. Allowed for here, and only when the kernel really
# is in a hotplugged device, so a loss any larger, or any other way, still fails. See the README's gaps.
dimm=$(echo "info memdev" | qm monitor "$VMID" 2>/dev/null | sed -n 's/^ *size: *\([0-9]*\).*/\1/p' | sort -n | head -1)
dimm=$((${dimm:-0} / 1048576))
kernel_at=$(box "awk -F- '/Kernel code/ { print \$1; exit }' /proc/iomem" | tr -d ' ')
want=$((MEM * 85 / 100))
if [ -n "$kernel_at" ] && [ "$((0x$kernel_at))" -ge $((0x100000000)) ]; then
	note "the kernel is at 0x$kernel_at, inside a hotplugged memory device of $dimm MiB, which is lost to it"
	want=$((want - dimm))
fi
if [ "$total" -gt "$want" ]; then pass "the box has the memory it was given, less what's said above: $total MiB of $MEM, more than $want"; else fail "the box has $total MiB of $MEM, not more than $want"; fi
arc=$(box cat /sys/module/zfs/parameters/zfs_arc_max)
check "the ARC cap is what the platform's rule gives for this memory" "$(box fw-platform arc-max)" "$arc"
if [ "$arc" -gt $((256 * 1048576)) ]; then pass "and more than the floor a 1 GiB box gets: $((arc / 1048576)) MiB"; else fail "the ARC cap is the floor, $((arc / 1048576)) MiB"; fi
check "max-entries is sized from all of it" "$(box "awk '/^MemTotal/ { print int(\$2 * 1024 / 16384) }' /proc/meminfo")" "$(box cat /proc/sys/net/netfilter/nf_conntrack_max)"

note "a CPU added while running stays offline, as no kernel option brings it up"
check "CPUs at boot are all online" 0-1 "$(box cat /sys/devices/system/cpu/online)"
put vcpus "$CORES"
sleep 3
check "the added CPUs are present" "0-$((CORES - 1))" "$(box cat /sys/devices/system/cpu/present)"
check "and offline" 0-1 "$(box cat /sys/devices/system/cpu/online)"

note "control: the same boot without the option comes up short"
line=$(box zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT)
check_has "the stored command line has it" memhp_default_state=online "$line"
without=$(echo "$line" | sed 's/ *memhp_default_state=online//')
box "zfs set 'org.zfsbootmenu:commandline=$without' zroot/ROOT"
reboot_box "without the option"
boot_up "the boot without the option"
check_hasnt "the command line hasn't got it" memhp_default_state "$(box cat /proc/cmdline)"
off=$(offline_blocks)
if [ "$off" -gt 0 ]; then pass "control: $off memory blocks are offline without it"; else fail "control: nothing is offline without the option, so the check above can't fail"; fi
short=$(memtotal_mib)
if [ "$short" -lt 1200 ]; then pass "control: the box has only $short MiB of $MEM without it"; else fail "control: the box has $short MiB without the option"; fi
box "zfs set 'org.zfsbootmenu:commandline=$line' zroot/ROOT"
check "the command line is back" "$line" "$(box zfs get -H -o value org.zfsbootmenu:commandline zroot/ROOT)"

restore
check "the VM's memory is as it was" "$ORIG_MEM" "$(cfg memory)"
check "and its hotplug setting" "$ORIG_HOTPLUG" "$(cfg hotplug)"
check_has "the box boots with its option again" memhp_default_state=online "$(box cat /proc/cmdline)"
check "and no memory block is offline" 0 "$(offline_blocks)"
results

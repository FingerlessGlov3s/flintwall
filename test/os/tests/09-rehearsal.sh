#!/bin/sh
# A rehearsal of the real box's phases, by the same script, on a VM set up the same way: Alpine on
# ext4 with a swap partition and a FAT ESP, a static address, and one authorized key. Nothing reaches
# the box except through that one SSH session. So this also proves the new install comes up on the
# same address with the same key, unattended, from the old system alone, with no disc.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

BUILDER_ADDR=${BUILDER_ADDR:-10.90.0.22}
builder() { ssh $SSH_OPTS "root@$BUILDER_ADDR" "$@"; }

note "the old system, built on the builder"
tar -C "$WORK/tests/.." -cf - build-tests/make-old-os.sh 2>/dev/null | builder 'mkdir -p /root/m1; tar -C /root/m1 -xf -'
pubkey | builder 'cat >/root/m1/rehearsal-keys'
if builder "KEYS=/root/m1/rehearsal-keys ADDR=$BOX/24 GW=10.90.0.1 OUT=/root/m1/out sh /root/m1/build-tests/make-old-os.sh"; then pass "built"; else
	fail "the old system didn't build"
	results
fi
qm stop "$VMID" >/dev/null 2>&1
wait_stopped 30
qm set "$VMID" --delete ide2 >/dev/null 2>&1
qm set "$VMID" --delete ide3 >/dev/null 2>&1
blank_box
# The phases name the disk by its serial, as a real box's has one.
VOL=$(qm config "$VMID" | sed -n "s/^scsi0: \($DISK_STORE:[^,]*\).*/\1/p")
qm set "$VMID" --scsi0 "$VOL,serial=FWLABREHEARSAL" >/dev/null
DEV=$(disk_path scsi0)
lvchange -ay "$DEV" 2>/dev/null
builder 'zstd -1 -c -T0 /root/m1/out/old-os.img' | zstd -d -c | dd of="$DEV" bs=1M conv=sparse iflag=fullblock status=none
sync
to_real_boot_order
cold_boot "old system"
if wait_ssh 180; then pass "the old system is up"; else
	fail "the old system didn't come up"
	serial_since | tail -20 | cut -c1-120
	results
fi

P() {
	note "phase: $1"
	ROOT_KEY=$ROOT_KEY ADMIN_PASSWORD_HASH=$(test_password_hash) TARGET="root@$BOX" INSTALLER="$WORK/installer.efi" OUT="$WORK/rehearsal" PRIMARY=serial WD_IDENTITY=i6300ESB WD_ID=i6300 WD_DRIVER=i6300esb MENU_WAIT=30 WD_HOLD=20 HOLD=${HOLD:-300} sh realbox/phase.sh "$1"
	rc=$?
	echo "phase $1: exit $rc"
	[ "$rc" = 0 ] || FAILED=1
	return "$rc"
}
mkdir -p "$WORK/rehearsal"
P prepare || results
check_has "the disk reports a serial, as the phases name it by that" FWLABREHEARSAL "$(box 'tail -c +5 /sys/block/sda/device/vpd_pg80')"
serial_mark "wd-firmware"
WD_WATCH=20 P wd-firmware || results
serial_mark "wd-reset"
P wd-reset || results

note "the firmware reaches the installer by accident, with no answer file: nothing happens by itself"
disk_sum() { dd if="$DEV" bs=1M count=8 status=none 2>/dev/null | sha256sum | cut -d' ' -f1; }
box 'efibootmgr -q -C -d /dev/sda -p 1 -L "Flintwall installer" -l "\\EFI\\FW\\INSTALL.EFI"; efibootmgr -q -n $(efibootmgr | sed -n "s/^Boot\([0-9A-F]\{4\}\)\*\{0,1\} Flintwall installer\t.*/\1/p"); sync'
serial_mark "installer, by accident, no answer"
box reboot
serial_wait 'no answer file found' 120 >/dev/null && pass "it says there's no answer file" || fail "it didn't say so"
serial_wait 'Press Enter to install from this console' 30 >/dev/null && pass "and waits for someone at a console" || fail "no prompt"
sleep 20
serial_since | grep -a 'zpool create\|sgdisk' && fail "it touched the disk" || pass "and touches no disk"
qm stop "$VMID" >/dev/null
wait_stopped 20
cold_boot "back from the accident"
wait_ssh 120 && pass "the old system boots, untouched" || {
	fail "the old system is gone"
	results
}
box "for n in \$(efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} Flintwall installer\\t.*/\\1/p'); do efibootmgr -q -B -b \$n; done"

note "a wipe answer that fails its preflight doesn't stay behind, armed"
box 'mkdir -p /boot/efi/flintwall'
{
	echo answer-version=1
	echo on-failure=reboot
	echo action=install
	echo wipe=yes
	echo disks=/dev/sdz
	echo mgmt-port=mac:$(mac_of net0)
	echo mgmt-ipv4=$BOX/24
	echo admin-ssh-key=$(pubkey)
	echo "admin-password-hash=$(test_password_hash)"
} | box 'cat >/boot/efi/flintwall/answer.conf; sync'
box 'efibootmgr -q -C -d /dev/sda -p 1 -L "Flintwall installer" -l "\\EFI\\FW\\INSTALL.EFI"; efibootmgr -q -n $(efibootmgr | sed -n "s/^Boot\([0-9A-F]\{4\}\)\*\{0,1\} Flintwall installer\t.*/\1/p"); sync'
serial_mark "a failed wipe answer"
box reboot
serial_wait 'removed the answer file' 120 >/dev/null && pass "the installer says it removed it" || fail "it didn't say so"
sleep 10
wait_ssh 120 && pass "the old system boots, untouched" || {
	fail "the old system is gone"
	results
}
if box 'test -e /boot/efi/flintwall/answer.conf'; then fail "the answer is still there"; else pass "the answer isn't on the ESP any more"; fi
box "for n in \$(efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} Flintwall installer\\t.*/\\1/p'); do efibootmgr -q -B -b \$n; done"
serial_mark "dry-run"
P dry-run || results
serial_since | grep -a 'flintwall-install:' | cut -c14-120 | head -12
serial_mark "beside"
P beside || results
serial_since | grep -a 'flintwall-install:' | cut -c14-120 | tail -8
serial_mark "trial"
P trial || results
check_has "the hook armed the watchdog in ZFSBootMenu" 'flintwall-zbm: watchdog armed' "$(serial_since)"
serial_mark "normal"
P normal || results
serial_mark "record"
P record || results
serial_mark "menu-wait"
P menu-wait || results
serial_mark "install"
P install || results
serial_since | grep -a 'flintwall-install:' | cut -c14-120 | tail -8

note "the new system, from outside"
check "on a Flintwall root" zroot/ROOT/fw-$IMG_VERSION "$(box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts")"
check "the old system's disk layout is gone" "BF00" "$(box "sgdisk -p /dev/sda | awk '\$1 == 2 { print \$6 }'")"
check "same address, by the very connection" "$BOX/24" "$(box "ip -4 -o addr show dev eth0 | awk '{ print \$4 }'")"
check "same gateway" "default via 10.90.0.1 dev eth0" "$(box 'ip route show default' | cut -d' ' -f1-5)"
check "the same one key" 1 "$(box 'wc -l </config/auth/authorized_keys' | tr -d ' ')"
box 'efibootmgr' | grep -aE '^Boot(Order|Current)|Flintwall' | cut -c1-70
serial_mark "after"
P after || results
reboot_box "a plain reboot of the new system"
if wait_ssh 120; then pass "it comes back by itself"; else fail "no SSH after a plain reboot"; fi

note "and on from there, as the real box goes: a new build's root as a trial, then an install over itself"
BUILDER_OUT=/root/m1/out
builder "cat $BUILDER_OUT/rootfs-$IMG_VERSION.tar" >"$WORK/rootfs.tar"
serial_mark "new-build"
ROOTFS=$WORK/rootfs.tar NEW_BE=fw-new-build P new-build || results
rm -f "$WORK/rootfs.tar"
reboot_box "a plain reboot, after the trial"
wait_ssh 120 || fail "no SSH after the trial"
serial_mark "install over itself"
ESP_DIR=/run/esp P prepare || results
guid=$(box 'zpool get -H -o value guid zroot')
ESP_DIR=/run/esp P install || results
if [ "$(box 'zpool get -H -o value guid zroot')" != "$guid" ]; then pass "it's a new pool"; else fail "the pool is the old one, so nothing was installed"; fi
_t=$(date +%s)
while [ -n "$(box /usr/libexec/flintwall/core-state 2>/dev/null)" ] && [ $(($(date +%s) - _t)) -lt 40 ]; do sleep 1; done
check "the core has taken over on the new install" "table inet flintwall" "$(box 'nft list tables')"
check "with its first config, and the harness's root login" 2 "$(box 'ls /config/config/commits/ | grep -c commit.json')"
box poweroff
wait_stopped 60
qm set "$VMID" --scsi0 "$VOL" >/dev/null
results

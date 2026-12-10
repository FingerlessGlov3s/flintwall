#!/bin/sh
# Loose ends the questions touch on: a real qm terminal session, the display beside the serial port,
# microcode through kexec, and small facts the spec relies on.
# Run on the Proxmox host, after 00-baseline.sh. Leaves a screen capture in $WORK/evidence.
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
. tests/lib-trial.sh
serial_start

echo "=== facts"
fresh_box "facts"
box 'cat <<"EOS" | sh
echo "/etc/hostid bytes: $(od -A n -t x1 /etc/hostid)"
echo "zfs_arc_max: $(cat /sys/module/zfs/parameters/zfs_arc_max) (asked for 490733568)"
echo "cmdline: $(cat /proc/cmdline)"
echo "pool import used hostid: $(zdb -C zroot 2>/dev/null | grep hostid | tr -s " ")"
zpool get -H -o property,value compatibility,feature@block_cloning,feature@raidz_expansion,feature@fast_dedup zroot
zpool status zroot | grep -iE "status|action" ; echo "(no line above means no warning)"
grep -i microcode /proc/cpuinfo | head -1; dmesg | grep -i microcode | head -3
EOS'
box 'time fw-update trial 1.1.0 copy; efibootmgr -q -N; zfs inherit org.flintwall:trial zroot/ROOT/fw-1.1.0'

echo
echo "=== microcode: ZFSBootMenu passes one initrd, so intel-ucode.img in /boot is never loaded. Prepended to the initramfs, does it still boot?"
with_new_root '(cd /tmp/be/boot && cat intel-ucode.img amd-ucode.img initramfs-lts >i && mv i initramfs-lts && ls -l initramfs-lts)'
start_trial copy
sleep 3
expect_be "$NEW" 60
box 'dmesg | grep -iE "microcode|early" | cut -c1-100 | head -5; lsmod | grep -c "^zfs"'

echo
echo "=== a real operator's session: qm terminal, in a pty, logging in on the serial console"
fresh_box "qm terminal"
serial_stop
sleep 1
( sleep 3; printf '\r'; sleep 2; printf 'root\r'; sleep 3; printf 'echo logged-in-on-$(tty); cat /etc/flintwall-release | head -1; exit\r'; sleep 3; printf '\017' ) \
	| timeout 25 script -qfc "qm terminal $VMID" /tmp/qmterm.log >/dev/null 2>&1
sed 's/\x1b\[[0-9;?]*[a-zA-Z]//g' /tmp/qmterm.log | tr -d '\r' | grep -vE '^$' | tail -n 14 | cut -c1-100
grep -q 'logged-in-on-/dev/ttyS0' /tmp/qmterm.log && pass "logged in through qm terminal" || fail "no login through qm terminal"
serial_start

echo
echo "=== the display: a VGA card beside the serial port. Where do the menu, kernel messages and login appear?"
AFTER_ROLLBACK='qm set "$VMID" --vga std >/dev/null'
fresh_box "display"
cl=$(box '. /etc/flintwall/zbm.conf; echo "$ZBM_CMDLINE"' | sed 's/zbm.timeout=3/zbm.timeout=25/')
box "mkdir -p /tmp/e; mount -t vfat /dev/sda1 /tmp/e; fwimage efi-cmdline /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI /tmp/e/EFI/ZBM/Z.new '$cl'; mv /tmp/e/EFI/ZBM/Z.new /tmp/e/EFI/ZBM/ZFSBOOTMENU.EFI; sync; umount /tmp/e"
serial_mark "display boot"
box reboot
serial_wait 'Booting zroot/ROOT/fw-1.0.0 in' 60 >/dev/null || fail "no countdown on serial"
sleep 3
{ echo "screendump $WORK/evidence/display-during-menu.ppm"; sleep 2; } | qm monitor "$VMID" >/dev/null
serial_send '\r'
expect_be "$OLD" 60
sleep 3
{ echo "screendump $WORK/evidence/display-after-boot.ppm"; sleep 2; } | qm monitor "$VMID" >/dev/null
python3 - "$WORK"/evidence/display-*.ppm <<'PY'
# PPM to PNG, so a person can look at them. Standard library only.
import struct, sys, zlib
for path in sys.argv[1:]:
    data = open(path, "rb").read()
    parts = data.split(b"\n", 3)
    width, height = map(int, parts[1].split())
    pixels = parts[3]
    rows = b"".join(b"\0" + pixels[y * width * 3:(y + 1) * width * 3] for y in range(height))
    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) \
        + chunk(b"IDAT", zlib.compress(rows)) + chunk(b"IEND", b"")
    open(path[:-3] + "png", "wb").write(png)
PY
rm -f "$WORK"/evidence/display-*.ppm
qm stop "$VMID" >/dev/null 2>&1
qm set "$VMID" --vga serial0 >/dev/null
results

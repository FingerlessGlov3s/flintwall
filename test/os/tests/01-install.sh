#!/bin/sh
# The installer, unattended, on one disk. Refusals first: each must leave the disk as it was, shown
# by a marker that the good install then overwrites, which is the control.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
serial_start

MARK_TEXT=flintwall-test-marker
marker_write() { printf '%s' "$MARK_TEXT" | dd of="$(disk_path scsi0)" bs=512 seek=2048 conv=fsync status=none 2>/dev/null; }
marker_read() { dd if="$(disk_path scsi0)" bs=512 skip=2048 count=1 status=none 2>/dev/null | head -c ${#MARK_TEXT}; }

# refused <what> <text it must say> <answer lines>: boots the installer on a bad answer.
refused() {
	what=$1
	want=$2
	shift 2
	blank_box
	lvchange -ay "$(disk_path scsi0)" 2>/dev/null
	marker_write
	printf '%s\n' "$@" >"$WORK/answer.conf"
	answer_media <"$WORK/answer.conf"
	boot_installer "refusal: $what"
	if serial_wait 'flintwall-install: FAILED' 120 >/dev/null; then
		pass "$what: the installer stopped"
	else
		fail "$what: the installer didn't stop in 120 s"
	fi
	said=$(serial_since | grep -a 'flintwall-install: FAILED' | head -1)
	check_has "$what: says why" "$want" "$said"
	qm stop "$VMID" >/dev/null
	wait_stopped 20
	lvchange -ay "$(disk_path scsi0)" 2>/dev/null
	check "$what: the disk is as it was" "$MARK_TEXT" "$(marker_read)"
}

note "refusals"
GOOD="answer-version=1
action=install
wipe=yes
disks=/dev/sda
mgmt-port=mac:$(mac_of net0)
mgmt-ipv4=$BOX/24
admin-ssh-key=$(pubkey)
admin-password-hash=$(test_password_hash)"
# shellcheck disable=SC2086
oldifs=$IFS
IFS='
'
refused "no wipe=yes" "wipe=yes is required" $(echo "$GOOD" | grep -v '^wipe=')
refused "no disks" "disks= is required" $(echo "$GOOD" | grep -v '^disks=')
refused "an unknown key" "unknown setting" $GOOD "disk=/dev/sda"
refused "no credential" "no default credential" $(echo "$GOOD" | grep -v '^admin-')
refused "a key and no password (A-131)" "admin-password-hash is required" $(echo "$GOOD" | grep -v '^admin-password-hash=')
refused "a crypt hash, as admin's password is argon2id (A-460)" "must be an argon2id hash" $(echo "$GOOD" | grep -v '^admin-password-hash=') 'admin-password-hash=$6$m1testsalt$K9p2vQ0dYjzQ1dWbY2xV0'
refused "a zone in a management address" "not an address with a prefix" $(echo "$GOOD" | grep -v '^mgmt-ipv4=') "mgmt-ipv6=fe80::1%eth0/64"
refused "a mapped IPv6 address" "IPv4-mapped" $(echo "$GOOD" | grep -v '^mgmt-ipv4=') "mgmt-ipv6=::ffff:192.0.2.10/120"
refused "a disk that isn't here" "preflight failed" $(echo "$GOOD" | grep -v '^disks=') "disks=/dev/sdz"
refused "a disk too small for a mirror's name" "mirror needs two different disks" $(echo "$GOOD" | grep -v '^disks=') "disks=/dev/sda /dev/sda"
IFS=$oldifs

note "a good install, with a password as well as the key"
START_LINE=$(wc -l <"$LOG")
PASS_HASH=$(test_password_hash)
blank_box
lvchange -ay "$(disk_path scsi0)" 2>/dev/null
marker_write
export PASS_HASH
install_and_boot
lvchange -ay "$(disk_path scsi0)" 2>/dev/null
if [ "$(marker_read)" = "$MARK_TEXT" ]; then
	fail "control: the good install left the marker"
else
	pass "control: a good install does overwrite the marker"
fi

note "disk layout, read from the disk"
box 'sgdisk -p /dev/sda' | tee "$WORK/gpt.txt" | sed -n '/Number/,$p'
check "ESP type" EF00 "$(awk '$1 == 1 { print $6 }' "$WORK/gpt.txt")"
check "pool partition type" BF00 "$(awk '$1 == 2 { print $6 }' "$WORK/gpt.txt")"
check "ESP size, 512 MiB in 512-byte sectors" 1048576 "$(box 'cat /sys/block/sda/sda1/size')"
check "ESP filesystem label" FLINTWALL "$(box 'blkid /dev/sda1' | sed -n 's/.*LABEL="\([^"]*\)".*/\1/p')"

note "pool settings"
get_pool() { box "zpool get -H -o value $1 zroot"; }
check "ashift" 12 "$(get_pool ashift)"
check "autotrim" on "$(get_pool autotrim)"
check "compatibility" openzfs-2.3-linux "$(get_pool compatibility)"
check "bootfs" zroot/ROOT/fw-$IMG_VERSION "$(get_pool bootfs)"
check "hostid in the kernel" f1157a1 "$(box cat /proc/sys/kernel/spl/hostid)"
check "the pool isn't suspended or degraded" ONLINE "$(get_pool health)"
check "only the features OpenZFS 2.3 knows, as the setting asks" "" "$(box 'zpool status zroot | grep -i "action.*upgrade"')"

note "datasets"
get() { box "zfs get -H -o value $1 $2"; }
get_src() { box "zfs get -H -o value,source $1 $2" | tr '\t' ' '; }
check "the boot environment is read-only, set locally" "on local" "$(get_src readonly zroot/ROOT/fw-$IMG_VERSION)"
check "the boot environment doesn't auto-mount" noauto "$(get canmount zroot/ROOT/fw-$IMG_VERSION)"
check "compression" lz4 "$(get compression zroot/ROOT)"
check "atime" off "$(get atime zroot/ROOT)"
check "xattr" sa "$(get xattr zroot/ROOT)"
check "config mountpoint" /config "$(get mountpoint zroot/data/config-fw-$IMG_VERSION)"
check "config doesn't auto-mount" noauto "$(get canmount zroot/data/config-fw-$IMG_VERSION)"
check "log compression" zstd "$(get compression zroot/data/log)"
check "log sync, so a message logd acknowledges is on disk (A-432)" standard "$(get sync zroot/data/log)"
check "state mountpoint" /var/lib/flintwall "$(get mountpoint zroot/data/state)"
check "metrics quota, 512 MiB" 536870912 "$(box 'zfs get -Hp -o value quota zroot/data/metrics')"
check "reservation, 512 MiB" 536870912 "$(box 'zfs get -Hp -o value refreservation zroot/reserved')"
check "root prefix for the boot menu" 'root=ZFS=' "$(get org.zfsbootmenu:rootprefix zroot/ROOT/fw-$IMG_VERSION)"
check "/ is that dataset" zroot/ROOT/fw-$IMG_VERSION "$(box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts")"

note "this box's settings"
check "hostname came from the answer, through the state dataset" fw-test "$(box hostname)"
check "and the file the core uses holds it" fw-test "$(box cat /var/lib/flintwall/hostname)"
check "ARC cap, in the kernel, from platform.conf's formula" \
	"$(box "awk '/MemTotal/ { a = \$2 * 1024 / 8; m = 256 * 1048576; x = 1024 * 1048576; if (a < m) a = m; if (a > x) a = x; printf \"%d\", a }' /proc/meminfo")" \
	"$(box cat /sys/module/zfs/parameters/zfs_arc_max)"

note "no secret in the install's own log"
inst=$(box cat /var/log/flintwall-install.log)
check_has "control: the log is there, and has the install in it" "installed in" "$inst"
check_hasnt "no password hash in the log" "$PASS_HASH" "$inst"
check_hasnt "no password hash on serial, since this test's install" "$PASS_HASH" "$(tail -n +"$START_LINE" "$LOG")"
check_hasnt "no SSH key in the log" "$(pubkey | cut -d' ' -f2)" "$inst"
check_has "the fingerprint was shown" "SSH host key: 256 SHA256:" "$(grep -a 'SSH host key' "$LOG" | tail -1)"
real=$(box 'ssh-keygen -l -f /var/lib/flintwall/ssh/ssh_host_ed25519_key.pub' | cut -d' ' -f2)
check_has "and it's this box's key" "$real" "$(grep -a 'SSH host key' "$LOG" | tail -1)"

note "boot entries"
box 'efibootmgr -v' >"$WORK/bootlist.txt"
grep -aE '^Boot(Current|Order)|^Boot[0-9A-F]{4}' "$WORK/bootlist.txt" | cut -c1-70
order=$(sed -n 's/^BootOrder: //p' "$WORK/bootlist.txt")
first=$(echo "$order" | cut -d, -f1)
check_has "our entry is first in BootOrder" "Flintwall" "$(grep -a "^Boot$first" "$WORK/bootlist.txt")"
check "and it's what booted" "$first" "$(sed -n 's/^BootCurrent: //p' "$WORK/bootlist.txt")"
check_has "and it points at ZFSBootMenu" 'EFI\ZBM\ZFSBOOTMENU.EFI' "$(grep -a "^Boot$first" "$WORK/bootlist.txt")"
# What the installer itself set. OVMF adds its own entries back at the end at each boot, behind ours.
set_order=$(grep -a 'efibootmgr -q -o' "$LOG" | tail -1 | sed 's/.* -o //')
net=$(grep -aE 'MAC\(' "$WORK/bootlist.txt" | sed -n 's/^Boot\([0-9A-F]\{4\}\).*/\1/p')
[ -n "$net" ] && pass "control: network entries are in NVRAM: $(echo "$net" | tr '\n' ' ')" || fail "control: no network entries to prove anything"
note "the installer set BootOrder to $set_order"
serial_mark "no network boot"
qm stop "$VMID" >/dev/null
wait_stopped 20
cold_boot "boot with network entries behind ours"
wait_ssh 120 || fail "no SSH after a cold boot"
if serial_since | grep -aqE 'Start PXE|Start HTTP'; then fail "firmware tried the network first"; else pass "firmware went to the disk, with no network attempt"; fi

note "the USB image: an answer file on the stick itself, and a disk the stick isn't"
box poweroff
wait_stopped 60
# The box's disk is named by its serial in the stick's answer: with a stick on the bus the kernel may probe
# either disk first, so the stick was /dev/sda in some runs and the installer rightly refused (OSTEST-01-DISK-1).
BOXSER=FWTEST01BOX0
_v0=$(qm config "$VMID" | sed -n 's/^scsi0: //p')
case $_v0 in
*serial=*) BOXSER=$(echo "$_v0" | sed -n 's/.*serial=\([^,]*\).*/\1/p') ;;
*) qm set "$VMID" --scsi0 "$_v0,serial=$BOXSER" >/dev/null || fail "the box's disk could not be given a serial" ;;
esac
qm set "$VMID" --scsi1 "$DISK_STORE:1" >/dev/null
USB=$(disk_path scsi1)
lvchange -ay "$USB" 2>/dev/null
dd if="$WORK/usb.img" of="$USB" bs=1M conv=fsync status=none
m=$(mktemp -d)
mount -o loop,offset=1048576 "$USB" "$m"
mkdir -p "$m/flintwall"
DISKS=serial:$BOXSER ANSWER_HOSTNAME=fw-from-usb base_answer >"$m/flintwall/answer.conf"
umount "$m"
rmdir "$m"
blkdiscard -f "$(disk_path scsi0)"
reset_nvram
qm set "$VMID" --boot order=scsi1 >/dev/null
serial_mark "install from the USB image"
qm start "$VMID" >/dev/null
if serial_wait 'flintwall-install: DONE|flintwall-install: FAILED' 300 >/dev/null; then
	check_hasnt "the install from the USB image worked" FAILED "$(serial_since | grep -a 'flintwall-install: [DF]')"
else
	fail "the USB image's install said nothing final"
fi
# The stick is /dev/sdb1 or /dev/sda1, whichever the kernel probed first.
check_has "and it read the answer from the stick" "answer file found on /dev/sd" "$(serial_since)"
wait_stopped 60 || qm stop "$VMID" >/dev/null
qm set "$VMID" --delete scsi1 >/dev/null
for u in $(qm config "$VMID" | cut -d: -f1 | grep '^unused'); do qm set "$VMID" --delete "$u" >/dev/null 2>&1; done
to_real_boot_order
cold_boot "from what the USB image installed"
wait_ssh 120 && pass "up" || fail "no SSH"
check "with that answer's name" fw-from-usb "$(box hostname)"

note "motd and issue are ours"
motd=$(box cat /etc/motd)
check_has "motd names Flintwall" "Flintwall $IMG_VERSION" "$motd"
check_hasnt "motd doesn't send anyone to setup-alpine" "setup-alpine" "$motd"

note "the installer's disc left in: the box boots from its disk anyway"
box poweroff
wait_stopped 60
qm set "$VMID" --ide2 "$ISO_STORE:iso/$ISO,media=cdrom" >/dev/null
cold_boot "disc left in"
if wait_ssh 120; then pass "up, from the disk"; else fail "no SSH with the disc left in"; fi
if serial_since | grep -aq 'flintwall-install:'; then fail "the installer ran again"; else pass "the installer did not run again"; fi
box poweroff
wait_stopped 60
qm set "$VMID" --delete ide2 >/dev/null

note "boot time, five power-ons"
for i in 1 2 3 4 5; do
	t0=$(date +%s.%N)
	cold_boot "boot time $i"
	wait_ssh 120 || fail "no SSH on run $i"
	t1=$(date +%s.%N)
	echo "run $i: power on to SSH: $(echo "$t1 - $t0" | bc -l | cut -c1-5) s, kernel to SSH: $(box "cut -d' ' -f1 /proc/uptime") s"
	box poweroff
	wait_stopped 60
done

note "sizes"
cold_boot "sizes"
wait_ssh 120
box 'zfs get -H -o property,value used,logicalreferenced,compressratio zroot/ROOT/fw-'"$IMG_VERSION"'; du -sh /boot /lib/modules; ls -l /boot; mkdir -p /tmp/e; mount -t vfat -o ro /dev/sda1 /tmp/e; ls -l /tmp/e/EFI/ZBM /tmp/e/EFI/BOOT; df -k /tmp/e | tail -1; umount /tmp/e; free -m | head -2; wc -l </proc/modules'
results

#!/bin/sh
# Takes the freshly written disk through what the installer and first boot would do, then snapshots
# it. Answers question 1 (boot), the "delivering an update" part of 6, and 10 (boot time).
# Run on the Proxmox host, after host/write-disk.sh, with the box stopped.
#
# Snapshots left behind, for the other tests to roll back to:
#   base    new disk, one boot entry
#   base2   1.1.0 installed from a signed file, not yet tried
cd "$(dirname "$0")/.." || exit 1
. host/lib.sh
BUILDER=${BUILDER_ADDR:-10.90.0.22}
FWI=/root/out/flintwall-1.1.0.fwi

serial_start
qm delsnapshot "$VMID" base2 2>/dev/null
qm delsnapshot "$VMID" base 2>/dev/null

note "first boot: no boot entries in NVRAM, only the firmware's automatic ones"
serial_mark "baseline first boot"
qm start "$VMID"
expect_be zroot/ROOT/fw-1.0.0 120 || results
status

note "boot entry, as the installer would write it, first in BootOrder"
box "efibootmgr -q -c -d /dev/sda -p 1 -L Flintwall -l '\\EFI\\ZBM\\ZFSBOOTMENU.EFI'; efibootmgr | grep -E 'BootOrder|Flintwall'"

note "clean power off, to snapshot"
box poweroff
while qm status "$VMID" | grep -q running; do sleep 1; done
qm snapshot "$VMID" base >/dev/null 2>&1

note "boot time, five power-ons from a stopped VM"
for i in 1 2 3 4 5; do
	serial_mark "boot time run $i"
	t0=$(date +%s.%N)
	qm start "$VMID" >/dev/null
	wait_ssh 120 || fail "no SSH on run $i"
	t1=$(date +%s.%N)
	echo "run $i: power on to SSH: $(echo "$t1 - $t0" | bc -l | cut -c1-6) s, kernel to SSH: $(status_get uptime) s"
	serial_since | awk '
		/starting Boot/ { print "  firmware hands over  " $1 }
		/Booting zroot/ && !c { print "  menu countdown       " $1; c=1 }
		/Booting \/boot\/vmlinuz/ { print "  kexec                " $1 }
		/OpenRC.*starting/ { print "  OpenRC               " $1 }
		/login:/ { print "  login prompt         " $1 }'
	box poweroff
	while qm status "$VMID" | grep -q running; do sleep 1; done
done

note "update: start, then fetch the signed file"
qm start "$VMID" >/dev/null
wait_ssh 120 || fail "no SSH"
t0=$(date +%s)
ssh $SSH_OPTS "root@$BUILDER" "cat $FWI" | box 'cat >/var/lib/flintwall/state/update.fwi'
echo "transfer_seconds=$(($(date +%s) - t0))"
box 'ls -l /var/lib/flintwall/state/update.fwi'

note "tamper checks first, on copies. Each must be refused, and leave no dataset behind."
box 'cd /var/lib/flintwall/state
cp update.fwi bad-sig.fwi;      printf "\377" | dd of=bad-sig.fwi      bs=1 seek=10     conv=notrunc 2>/dev/null
cp update.fwi bad-manifest.fwi; printf "9"    | dd of=bad-manifest.fwi bs=1 seek=73     conv=notrunc 2>/dev/null
cp update.fwi bad-tar.fwi;      printf "\377" | dd of=bad-tar.fwi      bs=1 seek=100000 conv=notrunc 2>/dev/null
head -c 100 update.fwi > short.fwi
for f in bad-sig bad-manifest bad-tar short; do
	fw-update install $f.fwi >/dev/null 2>/tmp/err && echo "ACCEPTED $f" || echo "refused $f: $(cat /tmp/err | head -1)"
done
rm -f bad-*.fwi short.fwi
zfs list -H -o name -r zroot/ROOT' >/tmp/tamper.out 2>&1
cat /tmp/tamper.out
if grep -q ACCEPTED /tmp/tamper.out; then fail "a tampered file was accepted"; else pass "all tampered files refused"; fi
if grep -q fw-1.1.0 /tmp/tamper.out; then fail "a refused file left a dataset"; else pass "no dataset left behind"; fi

note "the real file"
box 'time fw-update install /var/lib/flintwall/state/update.fwi 2>&1; zfs list -o name,used,refer,logicalreferenced -r zroot/ROOT; zfs get -H -o name,value readonly,canmount,mountpoint zroot/ROOT/fw-1.1.0; zfs list -H -o name,origin,canmount,mountpoint zroot/data/config-fw-1.1.0; df -h /var/lib/flintwall/state | tail -1; rm /var/lib/flintwall/state/update.fwi; zpool list zroot'
box 'zfs list zroot/ROOT/fw-1.1.0 >/dev/null' && pass "1.1.0 installed" || fail "1.1.0 not installed"
[ "$(status_get bootfs)" = zroot/ROOT/fw-1.0.0 ] && pass "bootfs unchanged by install" || fail "bootfs changed"

box poweroff
while qm status "$VMID" | grep -q running; do sleep 1; done
qm snapshot "$VMID" base2 >/dev/null 2>&1
qm listsnapshot "$VMID"
results

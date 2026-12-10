#!/bin/sh
# Takes upstream's signed-release EFI, checks its hash against the release's list, and writes our
# kernel arguments into its .cmdline section. Nothing else in the file changes.
#
#   sh make-zbm-upstream.sh
#
# Output: /root/out/zbm-upstream.efi
set -eu

V=${ZBM_VERSION:-v3.1.0}
K=${ZBM_KERNEL:-linux6.18}
FILE=zfsbootmenu-release-x86_64-$V-$K.EFI
BASE=https://github.com/zbm-dev/zfsbootmenu/releases/download/$V
DIR=/root/zbm-up
OUT=/root/out

# Everything ZFSBootMenu needs from us, on one line:
#   console=         the last one is where the menu appears, so the serial port is last
#   zbm.timeout=     seconds before booting bootfs
#   zbm.hookroot=    a directory of hooks on the ESP, copied in before pools are imported
#   spl.spl_hostid=  match the pool first time, rather than failing an import and retrying
#   heartbeat=       see zbm/hooks/early-setup.d/05-trial-watchdog.sh
ZBM_CMDLINE=${ZBM_CMDLINE:-"loglevel=4 console=tty0 console=ttyS0,115200 zbm.timeout=3 spl.spl_hostid=0x0f1157a1 zbm.hookroot=/dev/disk/by-partlabel/ESP//EFI/ZBM/hooks i6300esb.heartbeat=60 iTCO_wdt.heartbeat=60"}

mkdir -p "$DIR" "$OUT"
cd "$DIR"
[ -f "$FILE" ] || wget -q "$BASE/$FILE"
[ -f sha256.txt ] || wget -q "$BASE/sha256.txt"
want=$(sed -n "s/^SHA256 ($FILE) = //p" sha256.txt)
have=$(sha256sum "$FILE" | cut -d' ' -f1)
[ "$want" = "$have" ] || { echo "hash mismatch on $FILE"; exit 1; }

# Padded, so fwimage can rewrite it in place on the box for a trial. Doesn't change what it means.
printf '%s' "$ZBM_CMDLINE" >"$OUT/zbm-cmdline"
printf '%-1024s' "$ZBM_CMDLINE" >/tmp/zbm-cmdline
# The way upstream's own zbm-kcl does it: remove the section and add it back at the same address.
[ "$(wc -c </tmp/zbm-cmdline)" -eq 1024 ] || { echo "command line too long"; exit 1; }
vma=$(objdump -h "$FILE" | awk '$2 == ".cmdline" { print $4 }')
objcopy --remove-section .cmdline "$FILE" /tmp/zbm-nocl.efi
objcopy --add-section .cmdline=/tmp/zbm-cmdline --change-section-vma ".cmdline=0x$vma" \
	/tmp/zbm-nocl.efi "$OUT/zbm-upstream.efi"
objdump -h "$OUT/zbm-upstream.efi" | grep -E "cmdline|initrd"
objcopy -O binary --only-section=.cmdline "$OUT/zbm-upstream.efi" /tmp/check
cat /tmp/check
echo
ls -l "$OUT/zbm-upstream.efi"

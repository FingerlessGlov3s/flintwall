#!/bin/sh
# Builds ZFSBootMenu from a pinned upstream tag, with upstream's own build container, adding the
# drivers and hook Flintwall needs. This is the "we build it ourselves in CI" of 08-os-platform.md.
#
#   sh make-zbm-own.sh
#
# Output: /root/out/zbm-own.efi
#
# What differs from upstream's release EFI:
#   lpc_ich and i2c_i801  iTCO_wdt can't bind without one of them, and upstream's has neither
#   the hook              inside the image, so it can't go missing from the ESP
#   the command line      embedded at build time, padded so fwimage can rewrite it for a trial
set -eu

V=${ZBM_VERSION:-v3.1.0}
HERE=$(cd "$(dirname "$0")" && pwd)
BUILD=/root/zbm-build
OUT=/root/out
BUILDER=/root/zbm-up/zbm-builder.sh
# watchdog.stop_on_reboot=0 is deliberately not here. fw-update adds it to TRIAL.EFI only. On a normal
# boot, any watchdog ZFSBootMenu's kernel has running must stop at kexec. See RESULTS.md.
# ZBM_EXTRA is for tests: a VM on q35 has two watchdogs, and module_blacklist=iTCO_wdt isolates one.
CMDLINE=${ZBM_CMDLINE:-"loglevel=4 panic=10 console=tty0 console=ttyS0,115200 zbm.timeout=3 i6300esb.heartbeat=60 iTCO_wdt.heartbeat=60${ZBM_EXTRA:+ $ZBM_EXTRA}"}

rm -rf "$BUILD/build"
mkdir -p "$(dirname "$BUILDER")" "$BUILD/dracut.conf.d" "$BUILD/hooks" "$OUT"
[ -f "$BUILDER" ] || wget -q -O "$BUILDER" \
	"https://github.com/zbm-dev/zfsbootmenu/releases/download/$V/zbm-builder.sh"

cp "$HERE/../zbm/hooks/early-setup.d/05-trial-watchdog.sh" "$BUILD/hooks/"
chmod +x "$BUILD/hooks/05-trial-watchdog.sh"
cat >"$BUILD/dracut.conf.d/flintwall.conf" <<'CONF'
add_drivers+=" i6300esb iTCO_wdt iTCO_vendor_support lpc_ich i2c_i801 "
zfsbootmenu_early_setup+=" /build/hooks/05-trial-watchdog.sh "
CONF

# The hostid every box uses, so the first import doesn't fail and retry
zgenhostid -f -o "$BUILD/hostid" 0f1157a1

# The container's network setup wants iptables. Host networking avoids needing it on a build machine.
bash "$BUILDER" -b "$BUILD" -O --network=host -- -t "$V" \
	-e '.EFI.Enabled = true' \
	-e '.Components.Enabled = false' \
	-e ".Kernel.CommandLine = \"$CMDLINE\"" \
	-e '.Kernel.Prefix = "zfsbootmenu"' \
	-e '.EFI.Versions = false'

efi=$(ls -t "$BUILD"/build/*.EFI | head -n 1)
ls -l "$BUILD"/build/
# Pad the command line, as make-zbm-upstream.sh does. See its comments.
printf '%s' "$CMDLINE" >"$OUT/zbm-cmdline"
printf '%-1024s' "$CMDLINE" >/tmp/zbm-cmdline
[ "$(wc -c </tmp/zbm-cmdline)" -eq 1024 ] || { echo "command line too long"; exit 1; }
vma=$(objdump -h "$efi" | awk '$2 == ".cmdline" { print $4 }')
objcopy --remove-section .cmdline "$efi" /tmp/zbm-nocl.efi
objcopy --add-section .cmdline=/tmp/zbm-cmdline --change-section-vma ".cmdline=0x$vma" \
	/tmp/zbm-nocl.efi "$OUT/zbm-own.efi"
objdump -h "$OUT/zbm-own.efi" | grep -E ' \.(cmdline|initrd|linux) '
ls -l "$OUT/zbm-own.efi"

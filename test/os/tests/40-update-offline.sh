#!/bin/sh
# T-UPD-11: the offline routes of the update flow (step 4), on a real box. A release file reaches the box
# three ways with no network source: uploaded in chunks through the API (the CLI's session), uploaded over
# SSH with the file on standard input (the CLI sends the chunks itself), and read from a removable volume
# (scan-usb, install file=usb:...). Each staged file is installed with check=yes, which does everything but
# keep the result, so the bytes that arrived are the ones that verify. One changed byte is refused with its
# code at the point it is detected, and leaves nothing in staging. An index that was uploaded is read by
# check file=index.json through the same verification as a fetch.
#
# The USB volume is an ISO 9660 disc in the VM's CD drive: a removable block device the box's scan reads
# (a FAT stick is the same scan; the Proxmox API has no way to attach a USB stick image, so FAT is a gap).
#
# Needs the releases of the updates stage: $WORK/releases/lab.pub, flintwall-$GOOD-x86_64.fwi and index/.
cd "$(dirname "$0")/.." || exit 1
. ./lib.sh
. ./trial-lib.sh
. ./update-lib.sh
serial_start
# A floor for the checks this test reaches, about half of those it can run; 40, 53, 55 and 56 are set from a lab run on 2026-11-28 (42, 39, 63 and 21 checks).
need_checks 38
fresh_install || results

staged() { box "ls -1 $STAGE"; }
sha_local() { sha256sum "$REL/$1" | cut -d' ' -f1; }
sha_box() { box "sha256sum $STAGE/$1 | cut -d' ' -f1"; }
size=$(wc -c <"$REL/$FILE")
CHUNK=$((6 * 1024 * 1024))

note "upload through the API in chunks of 6 MiB: a CLI session sends each chunk and its offset"
off=0
n=0
while [ "$off" -lt "$size" ]; do
	done_flag=no
	[ $((off + CHUNK)) -ge "$size" ] && done_flag=yes
	{
		printf '/system/update upload name=api-%s offset=%s done=%s data=' "$FILE" "$off" "$done_flag"
		dd if="$REL/$FILE" bs=$CHUNK skip=$n count=1 2>/dev/null | base64 | tr -d '\n'
		printf '\n'
	} | session | grep -q 'rc=0' || { fail "chunk $n at offset $off was refused"; break; }
	off=$((off + CHUNK))
	n=$((n + 1))
done
check "the file landed whole, byte for byte" "$(sha_local "$FILE")" "$(sha_box "api-$FILE")"
check_has "status lists it as an upload, with its version" "api-$FILE" "$(status)"
check_has "and where it came from" "upload" "$(box 'flint status /system/update 2>&1' | grep -a -A6 'staged-files')"
out=$(cli /system/update verify file=api-$FILE)
check_has "control: the uploaded file verifies" "rc=0" "$out"

note "upload over SSH with the file on standard input (A-1401), on both families"
out=$(box "flint /system/update upload name=ssh-$FILE; echo rc=\$?" <"$REL/$FILE" 2>&1)
check_has "the upload over IPv4's ssh ends well" "rc=0" "$out"
check "and is the same bytes" "$(sha_local "$FILE")" "$(sha_box "ssh-$FILE")"
# The same through the first user's CLI over IPv6: the API socket is the same, and the session's source is not.
# The first user's login runs the CLI itself, so the exit status is read here, not by a command on the box.
out=$(ADMIN_ADDR=$BOX6 admin "/system/update upload name=ssh6-$FILE" <"$REL/$FILE" 2>&1; echo rc=$?)
check_has "the upload over IPv6's ssh ends well" "rc=0" "$out"
check "and is the same bytes" "$(sha_local "$FILE")" "$(sha_box "ssh6-$FILE")"

note "one changed byte: refused when the whole header is in or at the end, and nothing is left behind"
before=$(staged)
python3 - "$REL/$FILE" "$WORK/flipped-$FILE" <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read())
d[len(d) - 5000] ^= 1          # in the payload, long after the header
open(sys.argv[2], 'wb').write(d)
PY
out=$(box "flint /system/update upload name=flip-$FILE; echo rc=\$?" <"$WORK/flipped-$FILE" 2>&1)
# The header (72 KiB) is whole after the first chunk and verifies; the payload's hash is checked when the
# last chunk closes the file, and a file that fails is deleted there.
check_hasnt "the flipped file is refused at the end of its upload" "rc=0" "$out"
check_has "with the payload's code" "E-UPDATE-PAYLOAD" "$out"
check_has "and says the file is deleted" "deleted" "$out"
check "no partial file of the flipped upload is kept" "" "$(staged | grep -c '^flip-' | sed 's/^0$//')"
out2=$(cli /system/update verify file=flip-$FILE)
check_hasnt "and it cannot be verified or installed: it is not staged" "rc=0" "$out2"
rm -f "$WORK/flipped-$FILE"
python3 - "$REL/$FILE" "$WORK/flipped-header-$FILE" <<'PY'
import sys
d = bytearray(open(sys.argv[1], 'rb').read())
d[16 + 20] ^= 1                # in the first signature slot
open(sys.argv[2], 'wb').write(d)
PY
out=$(box "flint /system/update upload name=flip2-$FILE; echo rc=\$?" <"$WORK/flipped-header-$FILE" 2>&1)
check_hasnt "a changed signature is refused at the upload itself" "rc=0" "$out"
check_has "with its code" "E-UPDATE-SIG" "$out"
rm -f "$WORK/flipped-header-$FILE"
check "no partial file of the refused upload is kept" "" "$(staged | grep -c '^flip2-' | sed 's/^0$//')"
# The control for both: the good file, uploaded the same way, was accepted above.
box "flint /system/update remove-staged name=flip-$FILE" >/dev/null 2>&1
box "flint /system/update remove-staged name=api-$FILE" >/dev/null 2>&1
box "flint /system/update remove-staged name=ssh6-$FILE" >/dev/null 2>&1
check "remove-staged frees the quota: only ssh-$FILE is left" "ssh-$FILE" "$(staged)"

note "install check=yes of the uploaded file: what was staged is what installs"
out=$(cli /system/update install file=ssh-$FILE check=yes ack=no-watchdog)
check_has "accepted for a check" "rc=0" "$out"
wait_state idle 300 && pass "the check ends idle" || fail "the check did not end: $(state)"
check_has "its report is in status" "passed" "$(status)"
check "nothing was prepared" "" "$(box "zfs list -H -o name | grep fw-$GOOD")"
check "still on $FROM" "$A" "$(root_now)"

note "an index uploaded, read by check file=: an offline box hears of a release"
if [ -s "$REL/index/index.json" ] && [ -s "$REL/index/index.json.minisig" ]; then
	for f in index.json index.json.minisig; do
		box "flint /system/update upload name=$f" <"$REL/index/$f" >/dev/null 2>&1 || fail "upload of $f"
	done
	out=$(cli /system/update check file=index.json)
	check_has "check file= is accepted" "rc=0" "$out"
	sleep 3
	check_has "the release is available" "$GOOD" "$(status)"
	check_has "from the staged index" "index.json" "$(box 'flint status /system/update 2>&1' | grep -a -A4 '"index"')"
	cp "$REL/index/index.json" "$WORK/index-bad.json"
	printf ' ' >>"$WORK/index-bad.json"
	box "flint /system/update upload name=index.json" <"$WORK/index-bad.json" >/dev/null 2>&1
	rm -f "$WORK/index-bad.json"
	out=$(cli /system/update check file=index.json)
	check_hasnt "control: an index changed after signing is refused" "rc=0" "$out"
	check_has "with its code" "E-UPDATE-INDEX-SIG" "$out"
else
	fail "no $REL/index: the updates stage makes it"
fi

note "a removable volume: scan-usb lists it, install file=usb: reads it, and it is unmounted again"
dir=$(mktemp -d)
cp "$REL/$FILE" "$dir/usb-$FILE"
mkdir -p "$ISO_DIR"
genisoimage -quiet -V FWUPDATE -r -o "$ISO_DIR/fw-update-usb.iso" "$dir"
rm -rf "$dir"
iso_publish "$ISO_DIR/fw-update-usb.iso"
out=$(cli /system/update scan-usb)
check_has "control: with nothing attached, the scan says there is no volume" "no USB volume" "$out"
qm set "$VMID" --ide3 "$ISO_STORE:iso/fw-update-usb.iso,media=cdrom" >/dev/null
sleep 5
out=$(cli /system/update scan-usb)
if echo "$out" | grep -q "usb-$FILE"; then
	pass "the scan lists the release on the volume"
else
	# A CD drive changed on a running VM may need a cold boot to be seen.
	box poweroff
	wait_stopped 60 || qm stop "$VMID" >/dev/null
	cold_boot "with the disc in"
	wait_ssh 200 || fail "no SSH with the disc in"
	wait_settled 120
	out=$(cli /system/update scan-usb)
fi
# The kernel is sealed after boot and isofs is not one of the core modules, so by default a disc cannot be
# read: the scan says so, with its code (the control). A FAT stick needs only vfat, which is core.
if ! echo "$out" | grep -q "usb-$FILE"; then
	check_has "control: with isofs not loaded the scan refuses the disc, with its code" "E-UPDATE-USB" "$out"
	check_has "and says what a disc needs (UPD-USB-1)" "preload-modules=all" "$out"
	settings "/system/settings set preload-modules=all" >/dev/null
	reboot_box "preload-modules=all, so isofs is loaded at boot"
	wait_up 300 || { fail "no SSH after the preload"; results; }
	out=$(cli /system/update scan-usb)
fi
check_has "the scan lists the release on the volume" "usb-$FILE" "$out"
dev=$(echo "$out" | grep -ao 'sr[0-9]*' | head -1)
check "nothing stays mounted under the scan's directory" "0" "$(box 'grep -c /run/flintwall/usb /proc/mounts')"
out=$(cli /system/update install file=usb:${dev:-sr0}/usb-$FILE check=yes ack=no-watchdog)
check_has "install file=usb: is accepted for a check" "rc=0" "$out"
wait_state idle 300 && pass "the check from the volume ends idle" || fail "the volume's check did not end: $(state)"
check_has "its report passed" "passed" "$(status)"
check_has "the file was copied into staging, with its source" "usb" "$(status)"
out=$(cli /system/update install file=usb:sdz9/usb-$FILE check=yes)
check_hasnt "control: a device that is not a removable volume is refused" "rc=0" "$out"
gap "a FAT stick is not tested: the Proxmox API cannot attach one as a USB device (the scan treats FAT and ISO 9660 alike)"
qm set "$VMID" --delete ide3 >/dev/null 2>&1

note "the staged files of every route are the same bytes, and the quota is the dataset's"
check "staging holds 1 GiB at most" 1073741824 "$(box 'zfs get -Hp -o value quota zroot/data/update')"
results

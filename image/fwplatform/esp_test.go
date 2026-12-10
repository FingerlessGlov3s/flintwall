package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const efiOut = `BootCurrent: 0002
BootOrder: 0002,0001
Boot0001* Flintwall disk 1	HD(1,GPT,11111111-aaaa-bbbb-cccc-000000000001,0x800,0x100000)/File(\EFI\BOOT\BOOTX64.EFI)
Boot0002* Flintwall disk 2	HD(1,GPT,22222222-AAAA-BBBB-CCCC-000000000002,0x800,0x100000)/File(\EFI\BOOT\BOOTX64.EFI)
Boot0003* UEFI PXE	MAC(001122334455,1)
`

func TestEntriesOnPartitionMatchesByGUID(t *testing.T) {
	entries, _ := ParseBootEntries(efiOut)
	got := EntriesOnPartition(entries, "22222222-aaaa-bbbb-cccc-000000000002") // case differs from the firmware's
	if len(got) != 1 || got[0].Num != "0002" {
		t.Errorf("disk 2's entry: %v", got)
	}
	if got := EntriesOnPartition(entries, "99999999-aaaa-bbbb-cccc-000000000009"); len(got) != 0 {
		t.Errorf("a GUID with no entry matched %v", got)
	}
	if got := EntriesOnPartition(entries, ""); len(got) != 0 {
		t.Errorf("an unknown GUID matched %v: an entry must not be taken for a disk by a guess", got)
	}
}

func TestPartGUIDAndBootCurrent(t *testing.T) {
	out := "Partition GUID code: C12A7328-F81F-11D2-BA4B-00A0C93EC93B (EFI system partition)\nPartition unique GUID: 22222222-AAAA-BBBB-CCCC-000000000002\nFirst sector: 2048\n"
	if g := PartGUID(out); g != "22222222-aaaa-bbbb-cccc-000000000002" {
		t.Errorf("guid %q", g)
	}
	if PartGUID("no such partition") != "" {
		t.Error("a guid from nothing")
	}
	if BootCurrent(efiOut) != "0002" || BootCurrent("BootOrder: 0001") != "" {
		t.Error("BootCurrent")
	}
}

func TestReferenceIsTheDiskBootedFrom(t *testing.T) {
	entries, _ := ParseBootEntries(efiOut)
	guids := map[string]string{"/dev/sda": "11111111-aaaa-bbbb-cccc-000000000001", "/dev/sdb": "22222222-aaaa-bbbb-cccc-000000000002"}
	disks := []string{"/dev/sda", "/dev/sdb"}
	if r := Reference(disks, guids, entries, "0002"); r != "/dev/sdb" {
		t.Errorf("booted from disk 2: %s", r)
	}
	// controls: nothing booted-from known, or a disk outside the pool, falls back to the first
	if r := Reference(disks, guids, entries, ""); r != "/dev/sda" {
		t.Errorf("no BootCurrent: %s", r)
	}
	if r := Reference([]string{"/dev/sdc"}, guids, entries, "0002"); r != "/dev/sdc" {
		t.Errorf("not in the pool: %s", r)
	}
}

func TestTreeDiffAndCopyTree(t *testing.T) {
	ref := map[string]string{"EFI/BOOT/BOOTX64.EFI": "a", "EFI/zbm/zfsbootmenu.efi": "b"}
	if d := TreeDiff(ref, map[string]string{"EFI/BOOT/BOOTX64.EFI": "a", "EFI/zbm/zfsbootmenu.efi": "b"}); len(d) != 0 {
		t.Errorf("equal trees differ: %v", d)
	}
	got := TreeDiff(ref, map[string]string{"EFI/BOOT/BOOTX64.EFI": "x", "old.efi": "z"})
	want := []string{"differs EFI/BOOT/BOOTX64.EFI", "extra old.efi", "missing EFI/zbm/zfsbootmenu.efi"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%v want %v", got, want)
	}

	src, dst := t.TempDir(), t.TempDir()
	write := func(root, p, text string) {
		f := filepath.Join(root, filepath.FromSlash(p))
		os.MkdirAll(filepath.Dir(f), 0o755)
		if err := os.WriteFile(f, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(src, "EFI/BOOT/BOOTX64.EFI", "new loader")
	write(src, "EFI/zbm/zfsbootmenu.efi", "menu")
	write(dst, "EFI/BOOT/BOOTX64.EFI", "old loader")
	write(dst, "stale.efi", "left over")
	want2, _ := hashTree(src)
	if err := copyTree(src, dst, want2); err != nil {
		t.Fatal(err)
	}
	have, _ := hashTree(dst)
	if d := TreeDiff(want2, have); len(d) != 0 {
		t.Errorf("after the copy: %s", strings.Join(d, ", "))
	}
	if _, err := os.Stat(filepath.Join(dst, "stale.efi")); err == nil {
		t.Error("the extra file stayed")
	}
}

func TestNextEntryLabelAndLoader(t *testing.T) {
	if got := NextEntryLabel(nil); got != "Flintwall disk 1" {
		t.Fatalf("no entries: %q", got)
	}
	es := []BootEntry{{Num: "0001", Label: "Flintwall disk 1"}, {Num: "0002", Label: "Other"}}
	if got := NextEntryLabel(es); got != "Flintwall disk 2" {
		t.Fatalf("one of ours: %q", got)
	}
	// disk 2's entry is gone but disk 3's is there: the label must not collide
	es = []BootEntry{{Num: "0001", Label: "Flintwall disk 1"}, {Num: "0003", Label: "Flintwall disk 3"}}
	if got := NextEntryLabel(es); got != "Flintwall disk 4" {
		t.Fatalf("a gap: %q", got)
	}
	if !hasLoader(map[string]string{"EFI/ZBM/ZFSBOOTMENU.EFI": "x"}) {
		t.Fatal("loader present but not seen")
	}
	if hasLoader(map[string]string{"EFI/ZBM/other.efi": "x"}) || hasLoader(nil) {
		t.Fatal("loader seen where there is none")
	}
}

// A command killed between its mount and its umount leaves the partition mounted under the tool's own
// directories; holding the lock, the next command clears it (it would otherwise make every read-write
// mount refuse as busy). Only those directories: the control is every other mount.
func TestStaleESPMountsAreOnlyOurOwn(t *testing.T) {
	mounts := "zroot/fw-1.0.0 / zfs ro 0 0\n" +
		"/dev/sda1 /run/flintwall/esp-chk-sda vfat ro,nodev 0 0\n" +
		"/dev/sda1 /run/flintwall/esp-rewrite vfat rw 0 0\n" +
		"/dev/sda1 /run/flintwall/esp-from vfat rw 0 0\n" +
		"/dev/sdc1 /run/flintwall/esp-to vfat rw 0 0\n" +
		"/dev/sdb1 /run/flintwall/esp-retire vfat rw 0 0\n" +
		"/dev/sdb1 /run/flintwall/esp-chk-sdb vfat ro 0 0\n" +
		"tmpfs /run tmpfs rw 0 0\n" +
		"/dev/sda1 /boot/efi vfat rw 0 0\n" +
		"tmpfs /run/flintwall/esp-rewrite-other tmpfs rw 0 0\n"
	got := strings.Join(staleESPMounts(mounts), " ")
	want := "/run/flintwall/esp-chk-sda /run/flintwall/esp-rewrite /run/flintwall/esp-from /run/flintwall/esp-to /run/flintwall/esp-retire /run/flintwall/esp-chk-sdb"
	if got != want {
		t.Errorf("got %q, want %q", got, want)
	}
	if n := len(staleESPMounts("zroot / zfs ro 0 0\n/dev/sda1 /boot/efi vfat rw 0 0\n")); n != 0 {
		t.Errorf("control: %d taken from a table with none of ours", n)
	}
}

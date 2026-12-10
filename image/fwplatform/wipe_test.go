package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const wipeList = "zroot\t30G\t2G\t28G\t-\t-\t0%\t6%\t1.00x\tONLINE\t-\n" +
	"  mirror-0\t30G\t2G\t28G\t-\t-\t0%\t6%\t-\tONLINE\t-\n" +
	"    /dev/sda2\t30G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
	"    /dev/nvme0n1p2\t30G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n"

// A-2373: the wipe is refused for a partition of the pool, the boot or pool partitions on a pool's disks,
// and anything in use. Control: a spare partition on a pool's disk, and one on another disk, are allowed.
func TestWipeRefusals(t *testing.T) {
	members, parts := poolDisks(wipeList), poolParts(wipeList)
	// A pool placed beside another system sits on a partition of its own that is neither 1 nor 2.
	parts = append(parts, "/dev/sde3")
	// An install beside another system has its boot partition on partition 3, and on another disk.
	boot := []string{"/dev/sda3", "/dev/sdf1"}
	inUse := mountedSources("/dev/sdc3 /data ext4 rw 0 0\ntmpfs /run tmpfs rw 0 0\n", "Filename Type Size Used Priority\n/dev/sdd1 partition 100 0 -2\n")
	for _, bad := range []string{"/dev/sda2", "/dev/sda1", "/dev/nvme0n1p1", "/dev/nvme0n1p2", "/dev/sdc3", "/dev/sdd1", "/dev/sde3", "/dev/sda3", "/dev/sdf1"} {
		if err := CheckWipeTarget(bad, members, parts, boot, inUse); err == nil {
			t.Errorf("%s was allowed", bad)
		}
	}
	for _, ok := range []string{"/dev/sda4", "/dev/nvme0n1p3", "/dev/sdb1", "/dev/sdc4", "/dev/sde4"} {
		if err := CheckWipeTarget(ok, members, parts, boot, inUse); err != nil {
			t.Errorf("control: %s was refused: %v", ok, err)
		}
	}
}

// A-2373: the wipe zeroes the first and last megabyte and nothing else. Controls: the middle keeps its bytes,
// and a short partition is zeroed whole.
func TestWipeZeroesTheEndsOnly(t *testing.T) {
	dir := t.TempDir()
	size := 3*probeSpan + 4096
	data := bytes.Repeat([]byte{0xA5}, size)
	path := filepath.Join(dir, "part")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if span, _ := nonZeroSpan(f, int64(size)); span == "" {
		t.Fatal("control: the data is not seen before the wipe")
	}
	if err := wipeEnds(f, int64(size)); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got[:probeSpan], make([]byte, probeSpan)) || !bytes.Equal(got[size-probeSpan:], make([]byte, probeSpan)) {
		t.Error("an end was not zeroed")
	}
	if !bytes.Equal(got[probeSpan:size-probeSpan], data[probeSpan:size-probeSpan]) {
		t.Error("the middle was changed")
	}
	if span, _ := nonZeroSpan(f, int64(size)); span != "" {
		t.Errorf("after the wipe the ends still hold something at %s", span)
	}
	short := filepath.Join(dir, "short")
	os.WriteFile(short, bytes.Repeat([]byte{1}, 1000), 0o600)
	g, _ := os.OpenFile(short, os.O_RDWR, 0)
	defer g.Close()
	if err := wipeEnds(g, 1000); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(short); !bytes.Equal(b, make([]byte, 1000)) {
		t.Error("a short partition was not zeroed whole")
	}
	if err := wipeEnds(g, 0); err == nil {
		t.Error("a partition with no size was taken")
	}
}

// A-2373: the refusal of a beside-pool partition that is not empty says how to clear it.
func TestBesideRefusalSaysHowToClearIt(t *testing.T) {
	msg := besideNotEmpty("/dev/sda3").Error()
	for _, want := range []string{"/dev/sda3", "wipe action", "isn't replaced"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal lacks %q: %s", want, msg)
		}
	}
}

// The partitions our boot entries start from are found by GUID, whatever their number. Controls: an
// entry that is not ours, and a GUID with no partition here, give none.
func TestOurBootPartitionsByGUID(t *testing.T) {
	dir := t.TempDir()
	for _, g := range []string{"11111111-aaaa-bbbb-cccc-000000000001", "33333333-aaaa-bbbb-cccc-000000000003"} {
		if err := os.WriteFile(filepath.Join(dir, g), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := "BootCurrent: 0001\nBootOrder: 0001,0002,0003\n" +
		"Boot0001* Flintwall disk 1\tHD(3,GPT,11111111-AAAA-bbbb-cccc-000000000001,0x800,0x100000)/File(/EFI/ZBM/ZFSBOOTMENU.EFI)\n" +
		"Boot0002* Flintwall disk 2\tHD(1,GPT,22222222-aaaa-bbbb-cccc-000000000002,0x800,0x100000)/File(/EFI/ZBM/ZFSBOOTMENU.EFI)\n" +
		"Boot0003* Other system\tHD(1,GPT,33333333-aaaa-bbbb-cccc-000000000003,0x800,0x100000)/File(/EFI/BOOT/BOOTX64.EFI)\n"
	got := ourBootPartitions(out, dir)
	if len(got) != 1 || got[0] != filepath.Join(dir, "11111111-aaaa-bbbb-cccc-000000000001") {
		t.Errorf("%v", got)
	}
}

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A mirror whose second disk has died and left the bus: the listing zpool gives still names it, by
// the path it had or by a number, and the kernel no longer lists the disk. The operator can
// still replace or detach it, which is the case a mirror exists for.
const (
	listDeadByPath = "zroot\t30G\t2G\t28G\t-\t-\t0%\t6%\t1.00x\tDEGRADED\t-\n" +
		"  mirror-0\t30G\t2G\t28G\t-\t-\t0%\t6%\t-\tDEGRADED\t-\n" +
		"    /dev/sda2\t30G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"    /dev/sdb2\t-\t-\t-\t-\t-\t-\t-\t-\tUNAVAIL\t-\n"
	listDeadByNumber = "zroot\t30G\t2G\t28G\t-\t-\t0%\t6%\t1.00x\tDEGRADED\t-\n" +
		"  mirror-0\t30G\t2G\t28G\t-\t-\t0%\t6%\t-\tDEGRADED\t-\n" +
		"    /dev/sda2\t30G\t-\t-\t-\t-\t-\t-\t-\tONLINE\t-\n" +
		"    1234567890123456\t-\t-\t-\t-\t-\t-\t-\t-\tUNAVAIL\t-\n"
)

func TestPoolMembersIncludeAMemberThatHasGone(t *testing.T) {
	if got := poolDisks(listDeadByPath); !slices.Equal(got, []string{"/dev/sda", "/dev/sdb"}) {
		t.Errorf("by path: %v", got)
	}
	if got := poolGUIDs(listDeadByPath); len(got) != 0 {
		t.Errorf("by path has no numbers: %v", got)
	}
	if got := poolGUIDs(listDeadByNumber); !slices.Equal(got, []string{"1234567890123456"}) {
		t.Errorf("by number: %v", got)
	}
	if got := poolDisks(listDeadByNumber); !slices.Equal(got, []string{"/dev/sda"}) {
		t.Errorf("the numbered member isn't a path: %v", got)
	}
}

func TestReplaceAndDetachNameADiskThatHasGone(t *testing.T) {
	const min = 8 << 30
	a := DiskInfo{Dev: "/dev/sda", Serial: "AAA", Bytes: 32 << 30}
	c := DiskInfo{Dev: "/dev/sdc", Serial: "CCC", Bytes: 32 << 30} // the new disk
	disks := []DiskInfo{a, c}                                      // sdb is not on the bus
	members := poolDisks(listDeadByPath)

	// By the name the pool lists it (the case that was refused: "isn't on this machine").
	tg, err := ResolveMemberTarget("/dev/sdb", disks, members, nil)
	if err != nil || tg.Disk != "/dev/sdb" || tg.Vdev != "/dev/sdb2" || tg.Present {
		t.Fatalf("the dead disk by name: %+v %v", tg, err)
	}
	old, nw, err := ResolveReplace("/dev/sdb", "serial:CCC", disks, members, nil, min)
	if err != nil || old.Vdev != "/dev/sdb2" || nw != "/dev/sdc" {
		t.Fatalf("replace the dead disk: %+v %s %v", old, nw, err)
	}
	// By the number, for a disk the pool has no path for.
	byNum := poolDisks(listDeadByNumber)
	tg, err = ResolveMemberTarget("1234567890123456", disks, byNum, poolGUIDs(listDeadByNumber))
	if err != nil || tg.Vdev != "1234567890123456" || tg.Disk != "" || tg.Present || tg.Token() != "1234567890123456" {
		t.Fatalf("the dead disk by number: %+v %v", tg, err)
	}
	if _, err := ResolveMemberTarget("9999999999", disks, byNum, poolGUIDs(listDeadByNumber)); err == nil || !strings.Contains(err.Error(), "no member") {
		t.Errorf("a number the pool doesn't list: %v", err)
	}
	// A serial can't name a disk that isn't here, and the refusal says what can.
	if _, err := ResolveMemberTarget("serial:BBB", disks, members, nil); err == nil || !strings.Contains(err.Error(), "no disk has the serial") || !strings.Contains(err.Error(), "number zpool shows") {
		t.Errorf("a dead disk by serial: %v", err)
	}
	// Controls: the disk that is here is still named as before, and a kernel name still means something
	// only when one disk could be meant.
	if tg, err := ResolveMemberTarget("serial:AAA", disks, members, nil); err != nil || !tg.Present || tg.Vdev != "/dev/sda2" {
		t.Errorf("control, the present disk by serial: %+v %v", tg, err)
	}
	both := []DiskInfo{a, {Dev: "/dev/sdb", Serial: "BBB", Bytes: 32 << 30}, c}
	if _, err := ResolveMemberTarget("/dev/sdb", both, members, nil); err == nil || !strings.Contains(err.Error(), "kernel name") {
		t.Errorf("control, a kernel name with two present: %v", err)
	}
	// Attach to the disk that is left, by name: the dead one can't be mistaken for it.
	ex, _, err := ResolveAttach("/dev/sda", "serial:CCC", disks, members, min)
	if err != nil || ex != "/dev/sda" {
		t.Errorf("attach beside a dead member: %s %v", ex, err)
	}
	// A disk outside the pool is not a member to replace.
	if _, _, err := ResolveReplace("/dev/sdc", "serial:AAA", disks, members, nil, min); err == nil {
		t.Error("a disk outside the pool was taken as the one to replace")
	}
}

func TestDetachCountsAMemberKnownOnlyByItsNumber(t *testing.T) {
	members := append(poolDisks(listDeadByNumber), poolGUIDs(listDeadByNumber)...)
	if err := CheckDetach("1234567890123456", members); err != nil {
		t.Errorf("a mirror whose other half is a number: %v", err)
	}
	if err := CheckDetach("/dev/sda", members[:1]); err == nil || !strings.Contains(err.Error(), "E-DISK-3") {
		t.Errorf("control, the only disk: %v", err)
	}
}

func TestBootPartitionIsCopiedFromTheReferenceNotTheDiskBeingReplaced(t *testing.T) {
	cases := []struct {
		name     string
		present  []string
		ref, old string
		want     string
	}{
		{"the old disk is the reference", []string{"/dev/sda", "/dev/sdb"}, "/dev/sdb", "/dev/sdb", "/dev/sda"},
		{"another disk is", []string{"/dev/sda", "/dev/sdb", "/dev/sdc"}, "/dev/sdc", "/dev/sda", "/dev/sdc"},
		{"no reference known", []string{"/dev/sda", "/dev/sdb"}, "", "/dev/sda", "/dev/sdb"},
		{"the only disk is the old one", []string{"/dev/sda"}, "/dev/sda", "/dev/sda", "/dev/sda"},
	}
	for _, c := range cases {
		if got := espSourceChoice(c.present, c.ref, c.old); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

func TestNonZeroSpanLooksAtTheStartAndTheEnd(t *testing.T) {
	size := int64(8 << 20)
	disk := make([]byte, size)
	look := func() string {
		got, err := nonZeroSpan(bytes.NewReader(disk), size)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := look(); got != "" {
		t.Fatalf("zeroes: %q", got)
	}
	disk[512] = 0x55 // a partition table's signature
	if got := look(); got != "the start" {
		t.Errorf("a byte at the start: %q", got)
	}
	disk[512] = 0
	disk[size-100] = 1 // a backup table, or a pool's last label
	if got := look(); got != "the end" {
		t.Errorf("a byte at the end: %q", got)
	}
	disk[size-100] = 0
	disk[size/2] = 1 // the middle is not looked at: a disk with data only there has no table to find
	if got := look(); got != "" {
		t.Errorf("the middle is read: %q", got)
	}
	if got, _ := nonZeroSpan(bytes.NewReader([]byte{0, 0, 1}), 3); got != "the start" {
		t.Errorf("a short device: %q", got)
	}
}

const sgdiskTwoPartitions = `Disk /dev/sdb: 67108864 sectors, 32.0 GiB
Logical sector size: 512 bytes
Partition table holds up to 128 entries
First usable sector is 34, last usable sector is 67108830

Number  Start (sector)    End (sector)  Size       Code  Name
   1            2048         1050623   512.0 MiB   EF00  EFI system partition
   3         1050624        67108830   31.5 GiB    8E00  Linux LVM
`

// The probe in the image names a short list of filesystems. A disk laid out as a boot partition
// and a volume-manager partition, which it names nothing on, was taken as empty and overwritten without
// force. The partition table and a start that isn't zeroes now count, and the message says what was found.
func TestHoldsSomethingIsNotJustWhatTheProbeNames(t *testing.T) {
	if got := partitionsOf(sgdiskTwoPartitions); !slices.Equal(got, []string{"partition 1 (EFI system partition)", "partition 3 (Linux LVM)"}) {
		t.Errorf("the table's rows: %q", got)
	}
	if got := partitionsOf("Disk /dev/sdb: 100 sectors\nNumber  Start (sector)    End (sector)  Size       Code  Name\n"); len(got) != 0 {
		t.Errorf("an empty table: %q", got)
	}
	blk := "/dev/sdb1: LABEL=\"X\" TYPE=\"vfat\"\n" // what the probe names: the boot partition only
	got := holdsSomething(blk, partitionsOf(sgdiskTwoPartitions), nil, "the start")
	for _, want := range []string{"/dev/sdb1 is vfat", "partition 3 (Linux LVM)"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q doesn't say %q", got, want)
		}
	}
	// Nothing the probe names and no table, but not zeroes: unknown is not empty.
	if got := holdsSomething("", nil, nil, "the start"); !strings.Contains(got, "isn't zeroes") {
		t.Errorf("a start that isn't zeroes: %q", got)
	}
	if got := holdsSomething("", nil, []string{"/dev/sdb2"}, ""); !strings.Contains(got, "/dev/sdb2 holds a ZFS pool") {
		t.Errorf("a pool: %q", got)
	}
	// The control: nothing at all is empty.
	if got := holdsSomething("", nil, nil, ""); got != "" {
		t.Errorf("an empty disk holds %q", got)
	}
}

func TestPartitionIsEmptyNeedsZeroes(t *testing.T) {
	dir := t.TempDir()
	zero := filepath.Join(dir, "zero")
	data := filepath.Join(dir, "data")
	os.WriteFile(zero, make([]byte, 3<<20), 0o600)
	b := make([]byte, 3<<20)
	b[4] = 'X'
	os.WriteFile(data, b, 0o600)
	if empty, err := partitionIsEmpty(zero); err != nil || !empty {
		t.Errorf("zeroes: %v %v", empty, err)
	}
	if empty, err := partitionIsEmpty(data); err != nil || empty {
		t.Errorf("data at the start, taken as empty: %v %v", empty, err)
	}
	if empty, _ := partitionIsEmpty(filepath.Join(dir, "none")); empty {
		t.Error("a partition that can't be read was taken as empty")
	}
}

// A boot menu file is replaced whole, by a rename, and a name left by a cut is never mistaken
// for the file. The controls: the new bytes are there after, nothing else is.
func TestWriteFileAtomicReplacesWhole(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ZFSBOOTMENU.EFI")
	if err := os.WriteFile(path, bytes.Repeat([]byte("old"), 1000), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("new"), 0o755); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Errorf("after: %q", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("a temporary name was left: %v", ents)
	}
	// A write that can't be made leaves the old file as it was: here the temporary name is a directory.
	if err := os.Mkdir(path+".new", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(path, []byte("newer"), 0o755); err == nil {
		t.Fatal("wrote over a name that can't be written")
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Errorf("a failed write changed the file: %q", b)
	}
}

func TestOurBootFilesAreOnlyOurs(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "EFI/ZBM"), 0o755)
	os.MkdirAll(filepath.Join(dir, "EFI/Microsoft/Boot"), 0o755)
	for _, f := range []string{"EFI/ZBM/ZFSBOOTMENU.EFI", "EFI/ZBM/TRIAL.EFI", "EFI/Microsoft/Boot/bootmgfw.efi"} {
		os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o644)
	}
	got := ourBootFiles(dir)
	want := []string{"EFI/ZBM/ZFSBOOTMENU.EFI", "EFI/ZBM/TRIAL.EFI"}
	if !slices.Equal(got, want) {
		t.Errorf("ours: %v, want %v (another system's file must stay)", got, want)
	}
}

// E-DISK-4 and E-DISK-5 carry their codes; the disk as big as the pool's and the disk with nothing on it
// are the controls.
func TestJoinRefusalsCarryTheirCodes(t *testing.T) {
	if err := checkNotSmaller("/dev/sdb", "/dev/sda", 16<<30, 16<<30); err != nil {
		t.Errorf("a disk the same size: %v", err)
	}
	if err := checkNotSmaller("/dev/sdb", "/dev/sda", 32<<30, 16<<30); err != nil {
		t.Errorf("a bigger disk: %v", err)
	}
	err := checkNotSmaller("/dev/sdb", "/dev/sda", 8<<30, 16<<30)
	if err == nil || !strings.HasPrefix(err.Error(), "E-DISK-4: ") || !strings.Contains(err.Error(), "/dev/sdb is smaller than /dev/sda") {
		t.Errorf("a smaller disk: %v", err)
	}
	if err := errHoldsSomething("/dev/sdb", "an ext4 filesystem"); !strings.HasPrefix(err.Error(), "E-DISK-5: ") || !strings.Contains(err.Error(), "ext4") || !strings.Contains(err.Error(), "force=yes") {
		t.Errorf("a disk with something on it: %v", err)
	}
}

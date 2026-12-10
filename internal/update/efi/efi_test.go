package efi

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakePE is the smallest PE file debug/pe reads with one section, .cmdline, of size bytes.
func fakePE(text string, size int) []byte {
	b := make([]byte, 0x200+size)
	copy(b, "MZ")
	binary.LittleEndian.PutUint32(b[0x3c:], 0x40)
	copy(b[0x40:], "PE\x00\x00")
	coff := b[0x44:]
	binary.LittleEndian.PutUint16(coff[0:], 0x8664)
	binary.LittleEndian.PutUint16(coff[2:], 1)
	sec := b[0x44+20:]
	copy(sec[0:8], ".cmdline")
	binary.LittleEndian.PutUint32(sec[8:], uint32(size))
	binary.LittleEndian.PutUint32(sec[12:], 0x1000)
	binary.LittleEndian.PutUint32(sec[16:], uint32(size))
	binary.LittleEndian.PutUint32(sec[20:], 0x200)
	copy(b[0x200:], text+strings.Repeat(" ", size-len(text)))
	return b
}

func TestCmdline(t *testing.T) {
	img := fakePE("zbm.timeout=5 iTCO_wdt.heartbeat=60", 1024)
	got, err := Cmdline(img)
	if err != nil || got != "zbm.timeout=5 iTCO_wdt.heartbeat=60" {
		t.Fatalf("%q %v", got, err)
	}
	trial := TrialCmdline(got, "zroot/ROOT/fw-1.1.0", 180)
	out, err := SetCmdline(img, trial)
	if err != nil {
		t.Fatal(err)
	}
	back, _ := Cmdline(out)
	for _, want := range []string{"zbm.prefer=zroot/ROOT/fw-1.1.0!", "watchdog.stop_on_reboot=0", "iTCO_wdt.heartbeat=90", "i6300esb.heartbeat=180", "it87_wdt.timeout=180", "zbm.timeout=5"} {
		if !strings.Contains(" "+back+" ", " "+want+" ") {
			t.Errorf("%q has no %s", back, want)
		}
	}
	if strings.Count(back, "iTCO_wdt.heartbeat=") != 1 {
		t.Errorf("the old heartbeat stayed: %q", back)
	}
	if !IsTrialCmdline(back) || IsTrialCmdline(got) {
		t.Error("IsTrialCmdline")
	}
	if len(out) != len(img) {
		t.Error("the file's size changed")
	}
	// The original is untouched.
	if again, _ := Cmdline(img); again != got {
		t.Error("SetCmdline changed its input")
	}
	if _, err := SetCmdline(img, strings.Repeat("x", 1025)); err == nil {
		t.Error("a line longer than the section was written")
	}
}

func TestESPWrite(t *testing.T) {
	d := t.TempDir()
	e := &ESP{Dir: d}
	if err := e.Write(TrialFile, []byte("one")); err != nil {
		t.Fatal(err)
	}
	if err := e.Write(TrialFile, []byte("two")); err != nil {
		t.Fatal(err)
	}
	if b, _ := e.Read(TrialFile); string(b) != "two" {
		t.Errorf("%q", b)
	}
	// A sync that fails leaves the old file, and no .NEW.
	e.Sync = func(string) error { return errors.New("I/O error") }
	if err := e.Write(TrialFile, []byte("three")); err == nil {
		t.Error("a failed sync was ignored")
	}
	if b, _ := e.Read(TrialFile); string(b) != "two" {
		t.Errorf("after a failed write: %q", b)
	}
	if _, err := os.Stat(filepath.Join(d, filepath.FromSlash(TrialFile)+".NEW")); !os.IsNotExist(err) {
		t.Error("a .NEW file was left behind")
	}
	e.Sync = nil
	if err := e.Copy(TrialFile, PreviousFile); err != nil {
		t.Fatal(err)
	}
	if b, _ := e.Read(PreviousFile); string(b) != "two" {
		t.Errorf("copy: %q", b)
	}
}

func firmware() *FakeFirmware {
	return &FakeFirmware{B: Boot{Entries: []BootEntry{{Num: "0001", Label: "Flintwall", Path: "HD(1)/File(" + MenuPath + ")"}, {Num: "0002", Label: "UEFI Shell"}}, Order: []string{"0001", "0002"}}}
}

func TestArmTrial(t *testing.T) {
	fw := firmware()
	num, err := ArmTrial(fw, "/dev/sda", 1)
	if err != nil {
		t.Fatal(err)
	}
	if fw.B.Next != num || fw.B.InOrder(num) || len(fw.B.Labelled(TrialLabel)) != 1 {
		t.Errorf("%+v", fw.B)
	}
	// The firmware boots it, and adds it to BootOrder by itself.
	fw.AddToOrder = true
	if cur := fw.Boot(); cur != num {
		t.Errorf("booted %s", cur)
	}
	if !fw.B.InOrder(num) {
		t.Fatal("the fake didn't add the entry to BootOrder, so this test can't fail")
	}
	if err := EndTrial(fw); err != nil {
		t.Fatal(err)
	}
	if fw.B.InOrder(num) || fw.B.Order[0] != "0001" {
		t.Errorf("after the trial: %v", fw.B.Order)
	}
	// The next update reuses the entry: one write, BootNext.
	fw.Writes = 0
	num2, err := ArmTrial(fw, "/dev/sda", 1)
	if err != nil || num2 != num || fw.Writes != 1 {
		t.Errorf("reuse: %s %v, %d writes", num2, err, fw.Writes)
	}
	// Two trial entries, from anything: one goes.
	_ = fw.Create("/dev/sda", 1, TrialLabel, TrialPath)
	if _, err := ArmTrial(fw, "/dev/sda", 1); err != nil || len(fw.B.Labelled(TrialLabel)) != 1 {
		t.Errorf("two: %v %+v", err, fw.B.Labelled(TrialLabel))
	}
	// One pointing somewhere else is made again.
	fw2 := firmware()
	fw2.B.Entries = append(fw2.B.Entries, BootEntry{Num: "0009", Label: TrialLabel, Path: `HD(1)/File(\EFI\OTHER.EFI)`})
	n, err := ArmTrial(fw2, "/dev/sda", 1)
	if err != nil || n == "0009" {
		t.Errorf("a wrong trial entry was used: %s %v", n, err)
	}
}

func TestEndTrialClearsBootNext(t *testing.T) {
	fw := firmware()
	num, _ := ArmTrial(fw, "/dev/sda", 1)
	// A trial cancelled before the reboot.
	if err := EndTrial(fw); err != nil {
		t.Fatal(err)
	}
	if fw.B.Next != "" || fw.B.InOrder(num) {
		t.Errorf("%+v", fw.B)
	}
	if fw.Boot() != "0001" {
		t.Error("the next boot wasn't the normal one")
	}
}

func TestParseBoot(t *testing.T) {
	out := "BootCurrent: 0003\nTimeout: 1 seconds\nBootNext: 0005\nBootOrder: 0001,0003\nBoot0001* Flintwall\tHD(1,GPT,x)/File(\\EFI\\ZBM\\ZFSBOOTMENU.EFI)\nBoot0005  Flintwall trial\tHD(1,GPT,x)/File(\\EFI\\ZBM\\TRIAL.EFI)\n"
	b := ParseBoot(out)
	if b.Current != "0003" || b.Next != "0005" || len(b.Order) != 2 || len(b.Entries) != 2 || b.Labelled(TrialLabel)[0].Num != "0005" {
		t.Errorf("%+v", b)
	}
	if got := b.Without("0003"); len(got) != 1 || got[0] != "0001" {
		t.Errorf("%v", got)
	}
}

func TestReadBootVar(t *testing.T) {
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "BootCurrent-"+GlobalGUID), []byte{6, 0, 0, 0, 0x0a, 0x00}, 0o644)
	if v, err := ReadBootVar(d, "BootCurrent"); err != nil || v != "000A" {
		t.Errorf("%q %v", v, err)
	}
	_ = os.WriteFile(filepath.Join(d, "BootNext-"+GlobalGUID), []byte{6, 0, 0}, 0o644)
	if _, err := ReadBootVar(d, "BootNext"); err == nil {
		t.Error("a short variable was read")
	}
}

// A normal menu that waits for a key for ever does not make the trial's menu wait: it counts
// down. Controls: a countdown or an immediate boot is the normal menu's own, and kept.
func TestTrialMenuNeverWaitsForAKey(t *testing.T) {
	for _, c := range []struct{ normal, want string }{
		{"zbm.timeout=-1 flintwall.pool=1", "zbm.timeout=5"},
		{"flintwall.pool=1 zbm.timeout=-1", "zbm.timeout=5"},
		{"zbm.timeout=30 flintwall.pool=1", "zbm.timeout=30"},
		{"zbm.timeout=0 flintwall.pool=1", "zbm.timeout=0"},
		{"flintwall.pool=1", ""},
	} {
		got := TrialCmdline(c.normal, "zroot/ROOT/fw-1.1.0", 180)
		if c.want == "" {
			if GetArg(got, "zbm.timeout") != "" {
				t.Errorf("%q: a timeout appeared: %q", c.normal, got)
			}
			continue
		}
		if !strings.Contains(" "+got+" ", " "+c.want+" ") || strings.Count(got, "zbm.timeout=") != 1 {
			t.Errorf("%q: %q has no single %s", c.normal, got, c.want)
		}
		if strings.Contains(got, "zbm.timeout=-") {
			t.Errorf("%q: the trial's menu waits: %q", c.normal, got)
		}
	}
}

// The trial's entry made on a disk that is no longer the one the menu is written to is made again.
func TestTrialEntryFollowsTheDiskTheMenuIsOn(t *testing.T) {
	fw := firmware()
	first, err := TrialEntryOn(fw, "/dev/sda", 1, "/dev/sda")
	if err != nil {
		t.Fatal(err)
	}
	// Control: the same disk again reuses the entry and writes nothing.
	w := fw.Writes
	again, err := TrialEntryOn(fw, "/dev/sda", 1, "/dev/sda")
	if err != nil || again != first || fw.Writes != w {
		t.Fatalf("same disk: %q %q %v, %d writes more", first, again, err, fw.Writes-w)
	}
	// The first disk is out: the entry is made on the other one, and the old entry is gone.
	moved, err := TrialEntryOn(fw, "/dev/sdb", 1, "/dev/sdb")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := fw.Read()
	got := b.Labelled(TrialLabel)
	if len(got) != 1 || got[0].Num != moved || !strings.Contains(got[0].Path, "/dev/sdb") {
		t.Fatalf("after the disk changed: %+v", got)
	}
	// No partition GUID known: nothing is compared, as before.
	if n, err := TrialEntryOn(fw, "/dev/sda", 1, ""); err != nil || n != moved {
		t.Fatalf("unknown guid: %q %v", n, err)
	}
}

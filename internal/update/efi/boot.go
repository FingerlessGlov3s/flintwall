package efi

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Firmware changes the boot variables. CmdFirmware runs efibootmgr, and FakeFirmware is in memory.
type Firmware interface {
	Read() (Boot, error)
	// Create makes an entry outside BootOrder.
	Create(disk string, part int, label, path string) error
	Delete(num string) error
	SetOrder(order []string) error
	SetNext(num string) error
	ClearNext() error
}

// Runner runs a command, for CmdFirmware.
type Runner func(ctx context.Context, name string, args ...string) (string, error)

// CmdFirmware runs efibootmgr. Each call is one variable write at most, so an update writes NVRAM
// as little as it can (M10's audit, "NVRAM writes").
type CmdFirmware struct{ Run Runner }

func (c CmdFirmware) run(args ...string) (string, error) {
	return c.Run(context.Background(), "efibootmgr", args...)
}

// Read implements Firmware.
func (c CmdFirmware) Read() (Boot, error) {
	out, err := c.run("-v")
	return ParseBoot(out), err
}

// Create implements Firmware.
func (c CmdFirmware) Create(disk string, part int, label, path string) error {
	_, err := c.run("-q", "-C", "-d", disk, "-p", strconv.Itoa(part), "-L", label, "-l", path)
	return err
}

// Delete implements Firmware.
func (c CmdFirmware) Delete(num string) error { _, err := c.run("-q", "-B", "-b", num); return err }

// SetOrder implements Firmware.
func (c CmdFirmware) SetOrder(order []string) error {
	if len(order) == 0 {
		return errors.New("refusing to leave BootOrder empty")
	}
	_, err := c.run("-q", "-o", strings.Join(order, ","))
	return err
}

// SetNext implements Firmware.
func (c CmdFirmware) SetNext(num string) error { _, err := c.run("-q", "-n", num); return err }

// ClearNext implements Firmware.
func (c CmdFirmware) ClearNext() error { _, err := c.run("-q", "-N"); return err }

// ArmTrial makes BootNext the trial's entry: one entry labelled "Flintwall trial", made once and
// reused, never in BootOrder. A second one, left by anything, is deleted. disk and part are where
// TRIAL.EFI is. It returns the entry's number.
func ArmTrial(fw Firmware, disk string, part int) (string, error) {
	num, err := TrialEntry(fw, disk, part)
	if err != nil {
		return "", err
	}
	return num, SetTrialNext(fw, num)
}

// TrialEntry is the first half of ArmTrial: it makes or finds the trial's boot entry, takes it out of
// BootOrder, and returns its number, without setting BootNext. A caller saves the number in its record
// before SetTrialNext, so a boot through the entry after a power cut is known to be a trial.
func TrialEntry(fw Firmware, disk string, part int) (string, error) {
	return TrialEntryOn(fw, disk, part, "")
}

// TrialEntryOn is TrialEntry that also checks the entry's disk. partUUID is the partition's GUID, as the
// firmware's path names it (HD(1,GPT,<guid>,...)). An entry made on another partition than the one the
// trial's menu is written to is made again: with its disk out of the pool the menu is only on the other
// disk, and BootNext would start a stale file or nothing. An empty partUUID checks nothing.
func TrialEntryOn(fw Firmware, disk string, part int, partUUID string) (string, error) {
	b, err := fw.Read()
	if err != nil {
		return "", err
	}
	trials := b.Labelled(TrialLabel)
	for _, e := range trials {
		wrongFile := e.Path != "" && !strings.Contains(strings.ToUpper(e.Path), strings.ToUpper(TrialPath))
		wrongDisk := partUUID != "" && e.Path != "" && !strings.Contains(strings.ToUpper(e.Path), strings.ToUpper(partUUID))
		if wrongFile || wrongDisk {
			// A trial entry that doesn't point at TRIAL.EFI on the partition the menu is on is wrong: make it again.
			if err := fw.Delete(e.Num); err != nil {
				return "", err
			}
			trials = slices.DeleteFunc(trials, func(x BootEntry) bool { return x.Num == e.Num })
		}
	}
	for len(trials) > 1 {
		if err := fw.Delete(trials[len(trials)-1].Num); err != nil {
			return "", err
		}
		trials = trials[:len(trials)-1]
	}
	if len(trials) == 0 {
		if err := fw.Create(disk, part, TrialLabel, TrialPath); err != nil {
			return "", err
		}
		if b, err = fw.Read(); err != nil {
			return "", err
		}
		trials = b.Labelled(TrialLabel)
		if len(trials) != 1 {
			return "", fmt.Errorf("made the trial's boot entry, and efibootmgr lists %d of them", len(trials))
		}
	}
	num := trials[0].Num
	if b.InOrder(num) {
		if err := fw.SetOrder(b.Without(num)); err != nil {
			return "", err
		}
	}
	return num, nil
}

// SetTrialNext is the second half: BootNext is the trial's entry, read back, and the entry is not in
// BootOrder.
func SetTrialNext(fw Firmware, num string) error {
	if err := fw.SetNext(num); err != nil {
		return err
	}
	b, err := fw.Read()
	if err != nil {
		return err
	}
	if b.Next != num {
		return fmt.Errorf("BootNext reads %q after setting it to %s", b.Next, num)
	}
	if b.InOrder(num) {
		return fmt.Errorf("the trial's entry %s is still in BootOrder", num)
	}
	return nil
}

// EndTrial runs at the end of every trial, passed or failed, and on the old version when it finds
// a trial record: the trial entry comes out of BootOrder, where some firmware puts entries by
// itself at the next boot (test/os/README.md, "What the real box showed"), and a BootNext still
// pointing at it is cleared.
func EndTrial(fw Firmware) error {
	b, err := fw.Read()
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range b.Labelled(TrialLabel) {
		if b.InOrder(e.Num) {
			errs = append(errs, fw.SetOrder(b.Without(e.Num)))
		}
		if b.Next == e.Num {
			errs = append(errs, fw.ClearNext())
		}
	}
	return errors.Join(errs...)
}

// FakeFirmware is the boot variables in memory. AddToOrder makes it do what the reference box's
// firmware does: put entries made outside BootOrder into it, after the first, at the next Boot.
type FakeFirmware struct {
	B          Boot
	AddToOrder bool
	Writes     int
	next       int
}

// Read implements Firmware.
func (f *FakeFirmware) Read() (Boot, error) {
	b := f.B
	b.Entries = append([]BootEntry{}, f.B.Entries...)
	b.Order = append([]string{}, f.B.Order...)
	return b, nil
}

// Create implements Firmware.
func (f *FakeFirmware) Create(disk string, part int, label, path string) error {
	f.Writes++
	n := 0x10 + f.next
	f.next++
	f.B.Entries = append(f.B.Entries, BootEntry{Num: fmt.Sprintf("%04X", n), Label: label, Path: "HD(" + strconv.Itoa(part) + ",GPT," + disk + ")/File(" + path + ")"})
	return nil
}

// Delete implements Firmware.
func (f *FakeFirmware) Delete(num string) error {
	f.Writes++
	f.B.Entries = slices.DeleteFunc(f.B.Entries, func(e BootEntry) bool { return e.Num == num })
	f.B.Order = slices.DeleteFunc(f.B.Order, func(n string) bool { return n == num })
	return nil
}

// SetOrder implements Firmware.
func (f *FakeFirmware) SetOrder(o []string) error {
	f.Writes++
	f.B.Order = append([]string{}, o...)
	return nil
}

// SetNext implements Firmware.
func (f *FakeFirmware) SetNext(n string) error { f.Writes++; f.B.Next = n; return nil }

// ClearNext implements Firmware.
func (f *FakeFirmware) ClearNext() error { f.Writes++; f.B.Next = ""; return nil }

// Boot is the firmware starting the machine: BootNext is used once and cleared, and with
// AddToOrder, entries outside BootOrder are added after the first.
func (f *FakeFirmware) Boot() string {
	cur := ""
	if f.B.Next != "" {
		cur, f.B.Next = f.B.Next, ""
	} else if len(f.B.Order) > 0 {
		cur = f.B.Order[0]
	}
	if f.AddToOrder {
		for _, e := range f.B.Entries {
			if !slices.Contains(f.B.Order, e.Num) {
				if len(f.B.Order) == 0 {
					f.B.Order = []string{e.Num}
				} else {
					f.B.Order = append(f.B.Order[:1], append([]string{e.Num}, f.B.Order[1:]...)...)
				}
			}
		}
	}
	f.B.Current = cur
	return cur
}

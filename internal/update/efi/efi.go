// Package efi does what an update needs on the ESPs and in the firmware's boot variables: the boot
// menu's command line inside its EFI file, a trial's own copy of the menu, the one trial boot entry,
// BootNext, and what BootCurrent says booted (09-updates.md, "Trial boot and automatic revert").
//
// fw-platform has the same command-line and efibootmgr code for the installer. This package is
// standard library only too, so fw-platform can use it in time.
package efi

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// Paths on an ESP, as efibootmgr writes them and as files.
const (
	MenuPath     = `\EFI\ZBM\ZFSBOOTMENU.EFI`
	TrialPath    = `\EFI\ZBM\TRIAL.EFI`
	PreviousPath = `\EFI\ZBM\PREVIOUS.EFI`
	MenuFile     = "EFI/ZBM/ZFSBOOTMENU.EFI"
	TrialFile    = "EFI/ZBM/TRIAL.EFI"
	PreviousFile = "EFI/ZBM/PREVIOUS.EFI"
	FallbackFile = "EFI/BOOT/BOOTX64.EFI"
	TrialLabel   = "Flintwall trial"
	PrevLabel    = "Flintwall previous menu"
)

// Cmdline reads a unified image's .cmdline section.
func Cmdline(image []byte) (string, error) {
	f, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return "", err
	}
	s := f.Section(".cmdline")
	if s == nil {
		return "", errors.New("no .cmdline section")
	}
	data, err := s.Data()
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(data), " \x00"), nil
}

// SetCmdline returns a copy of the image with a new command line, padded with spaces. The build pads
// the section, so nothing in the PE layout changes.
func SetCmdline(image []byte, text string) ([]byte, error) {
	f, err := pe.NewFile(bytes.NewReader(image))
	if err != nil {
		return nil, err
	}
	s := f.Section(".cmdline")
	if s == nil {
		return nil, errors.New("no .cmdline section")
	}
	size := int(s.Size)
	if int(s.VirtualSize) < size {
		size = int(s.VirtualSize)
	}
	if len(text) > size {
		return nil, fmt.Errorf("command line is %d bytes, the section holds %d", len(text), size)
	}
	start := int(s.Offset)
	if start+size > len(image) {
		return nil, errors.New(".cmdline section runs past the end of the file")
	}
	out := append([]byte{}, image...)
	copy(out[start:start+size], text+strings.Repeat(" ", size-len(text)))
	return out, nil
}

// SetArg sets key=value on a command line, replacing any it has, or removes it with an empty value.
func SetArg(line, key, value string) string {
	var out []string
	for _, f := range strings.Fields(line) {
		if f == key || strings.HasPrefix(f, key+"=") {
			continue
		}
		out = append(out, f)
	}
	if value != "" {
		out = append(out, key+"="+value)
	}
	return strings.Join(out, " ")
}

// GetArg reads key's value from a command line.
func GetArg(line, key string) string {
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}

// timerArg is each driver's argument for its length, and whether it resets on its second expiry.
var timerArg = map[string]struct {
	param string
	half  bool
}{
	"i6300esb": {"heartbeat", false}, "iTCO_wdt": {"heartbeat", true}, "sp5100_tco": {"heartbeat", false},
	"it87_wdt": {"timeout", false}, "w83627hf_wdt": {"timeout", false}, "f71808e_wdt": {"timeout", false}, "ipmi_watchdog": {"timeout", false},
}

// TrialMenuSeconds is how long a trial's menu counts down when the normal menu waits for a key for ever.
const TrialMenuSeconds = 5

// TrialCmdline is a trial's menu command line: the normal menu's, with the trial's timer on every
// driver, the watchdog kept running through kexec, and the trial's boot environment preferred, with
// ! so only that pool will do (A-61).
func TrialCmdline(normal, dataset string, seconds int) string {
	line := normal
	// A menu set to wait for a key for ever would hold the trial until its timer reset the box, and
	// the normal menu would then wait too: the trial's menu counts down whatever the normal one does.
	if v := GetArg(line, "zbm.timeout"); strings.HasPrefix(v, "-") {
		line = SetArg(line, "zbm.timeout", strconv.Itoa(TrialMenuSeconds))
	}
	for drv, a := range timerArg {
		v := seconds
		if a.half {
			v = seconds / 2
		}
		line = SetArg(line, drv+"."+a.param, strconv.Itoa(v))
	}
	line = SetArg(line, "watchdog.stop_on_reboot", "0")
	return SetArg(line, "zbm.prefer", dataset+"!")
}

// IsTrialCmdline says whether a menu's command line arms a trial: what the boot menu's hook keys on.
func IsTrialCmdline(line string) bool { return GetArg(line, "zbm.prefer") != "" }

// SHA256 is a file's hash in hex.
func SHA256(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ESP is one mounted ESP. Writes are by a new name, synced, read back and checked, then renamed
// over, so a power cut leaves the old file or the new one, never half of one: FAT has no journal
// (M10's audit, "Writing to FAT").
type ESP struct {
	Dir  string
	Sync func(path string) error // fsync of a file or directory. Nil uses os's
}

func (e *ESP) sync(p string) error {
	if e.Sync != nil {
		return e.Sync(p)
	}
	return syncPath(p)
}

// Read reads a file from the ESP.
func (e *ESP) Read(rel string) ([]byte, error) { return os.ReadFile(filepath.Join(e.Dir, rel)) }

// Write puts data at rel, whole or not at all.
func (e *ESP) Write(rel string, data []byte) error {
	final := filepath.Join(e.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(final), 0o755); err != nil {
		return err
	}
	tmp := final + ".NEW"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := e.sync(tmp); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	back, err := os.ReadFile(tmp)
	if err != nil || SHA256(back) != SHA256(data) {
		_ = os.Remove(tmp)
		return fmt.Errorf("%s on %s read back differently from what was written: the ESP may be failing", rel, e.Dir)
	}
	if err := os.Rename(tmp, final); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return e.sync(filepath.Dir(final))
}

// Copy copies one file on the ESP to another name, the same way.
func (e *ESP) Copy(from, to string) error {
	b, err := e.Read(from)
	if err != nil {
		return err
	}
	return e.Write(to, b)
}

// Free is the space left, which a trial's copy needs.
func Free(dir string) (int64, error) { return freeBytes(dir) }

// BootEntry is one firmware boot entry.
type BootEntry struct {
	Num   string
	Label string
	Path  string
}

// Boot is the firmware's boot variables as efibootmgr reports them.
type Boot struct {
	Entries []BootEntry
	Order   []string
	Next    string
	Current string
}

var bootLineRe = regexp.MustCompile(`^Boot([0-9A-Fa-f]{4})(\*?) (.*)$`)

// ParseBoot reads `efibootmgr -v`.
func ParseBoot(out string) Boot {
	var b Boot
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case strings.HasPrefix(line, "BootOrder: "):
			for _, n := range strings.Split(strings.TrimPrefix(line, "BootOrder: "), ",") {
				if n = strings.TrimSpace(n); n != "" {
					b.Order = append(b.Order, strings.ToUpper(n))
				}
			}
			continue
		case strings.HasPrefix(line, "BootNext: "):
			b.Next = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "BootNext: ")))
			continue
		case strings.HasPrefix(line, "BootCurrent: "):
			b.Current = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(line, "BootCurrent: ")))
			continue
		}
		m := bootLineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		label, path, _ := strings.Cut(m[3], "\t")
		b.Entries = append(b.Entries, BootEntry{Num: strings.ToUpper(m[1]), Label: strings.TrimSpace(label), Path: strings.TrimSpace(path)})
	}
	return b
}

// Labelled lists the entries with a label.
func (b Boot) Labelled(label string) []BootEntry {
	var out []BootEntry
	for _, e := range b.Entries {
		if e.Label == label {
			out = append(out, e)
		}
	}
	return out
}

// InOrder says whether an entry is in BootOrder.
func (b Boot) InOrder(num string) bool {
	for _, n := range b.Order {
		if n == num {
			return true
		}
	}
	return false
}

// Without is BootOrder with some entries taken out.
func (b Boot) Without(nums ...string) []string {
	var out []string
	for _, n := range b.Order {
		keep := true
		for _, x := range nums {
			keep = keep && n != x
		}
		if keep {
			out = append(out, n)
		}
	}
	return out
}

// GlobalGUID is the EFI global variables' vendor GUID.
const GlobalGUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c"

// ReadBootVar reads a 16-bit boot variable, such as BootCurrent, from efivarfs: four bytes of
// attributes, then the number, little-endian.
func ReadBootVar(efivars, name string) (string, error) {
	b, err := os.ReadFile(filepath.Join(efivars, name+"-"+GlobalGUID))
	if err != nil {
		return "", err
	}
	if len(b) != 6 {
		return "", fmt.Errorf("%s is %d bytes, not 6", name, len(b))
	}
	return fmt.Sprintf("%04X", binary.LittleEndian.Uint16(b[4:])), nil
}

package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Platform holds the constants in /etc/flintwall/platform.conf, which is the one place to
// change them. The ARC cap is here because the memory spike may move it.
type Platform struct {
	ArcDivisor  int64
	ArcMinMiB   int64
	ArcMaxMiB   int64
	ESPMiB      int64
	ReservedMiB int64
	MetricsMiB  int64
	MinDiskGiB  int64
	WarnDiskGiB int64
	Heartbeats  string
}

// LoadPlatform reads the plain key=value file. A missing or malformed value is an error: a
// wrong constant here would otherwise end up on every box installed from this image.
func LoadPlatform(path string) (Platform, error) {
	f, err := os.Open(path)
	if err != nil {
		return Platform{}, err
	}
	defer f.Close()
	v := map[string]string{}
	s := bufio.NewScanner(f)
	for s.Scan() {
		line := strings.TrimSpace(s.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, val, ok := strings.Cut(line, "="); ok {
			v[k] = strings.Trim(val, `"`)
		}
	}
	if err := s.Err(); err != nil {
		return Platform{}, err
	}
	var p Platform
	for key, dst := range map[string]*int64{
		"ARC_RAM_DIVISOR": &p.ArcDivisor, "ARC_MIN_MIB": &p.ArcMinMiB, "ARC_MAX_MIB": &p.ArcMaxMiB,
		"ESP_MIB": &p.ESPMiB, "RESERVED_MIB": &p.ReservedMiB, "METRICS_QUOTA_MIB": &p.MetricsMiB,
		"DISK_MIN_GIB": &p.MinDiskGiB, "DISK_WARN_GIB": &p.WarnDiskGiB,
	} {
		n, err := strconv.ParseInt(v[key], 10, 64)
		if err != nil || n <= 0 {
			return p, fmt.Errorf("%s: %s=%q is not a positive number", path, key, v[key])
		}
		*dst = n
	}
	if p.ArcMinMiB > p.ArcMaxMiB {
		return p, fmt.Errorf("%s: ARC_MIN_MIB is above ARC_MAX_MIB", path)
	}
	p.Heartbeats = v["ZBM_HEARTBEATS"]
	return p, nil
}

// ArcMaxBytes is RAM divided by the divisor, held between the two limits.
func (p Platform) ArcMaxBytes(ramBytes int64) int64 {
	const mib = 1024 * 1024
	return max(p.ArcMinMiB*mib, min(p.ArcMaxMiB*mib, ramBytes/p.ArcDivisor))
}

func memTotalBytes() (int64, error) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			kib, err := strconv.ParseInt(f[1], 10, 64)
			return kib * 1024, err
		}
	}
	return 0, fmt.Errorf("no MemTotal in /proc/meminfo")
}

// SetArg gives a command line with key set to value, replacing what's there. An empty value removes it.
func SetArg(line, key, value string) string {
	var out []string
	for _, f := range strings.Fields(line) {
		if !strings.HasPrefix(f, key+"=") {
			out = append(out, f)
		}
	}
	if value != "" {
		out = append(out, key+"="+value)
	}
	return strings.Join(out, " ")
}

// GetArg reads key from a command line.
func GetArg(line, key string) string {
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, key+"="); ok {
			return v
		}
	}
	return ""
}

// isNoSMT is a word that is the kernel's nosmt: bare, or nosmt=force.
func isNoSMT(f string) bool { return f == "nosmt" || strings.HasPrefix(f, "nosmt=") }

// mitigationsNoSMT is mitigations= with nosmt among its options, such as mitigations=auto,nosmt.
func mitigationsNoSMT(f string) bool {
	v, ok := strings.CutPrefix(f, "mitigations=")
	return ok && slices.Contains(strings.Split(v, ","), "nosmt")
}

// SMTOff reports whether a command line turns SMT off, as the kernel reads it: nosmt,
// nosmt=force, or mitigations= with nosmt.
func SMTOff(line string) bool {
	for _, f := range strings.Fields(line) {
		if isNoSMT(f) || mitigationsNoSMT(f) {
			return true
		}
	}
	return false
}

// SetSMT gives a command line with SMT on or off, changing only the nosmt word. off adds a bare
// nosmt, unless something there turns SMT off already. on removes nosmt and nosmt=force.
// mitigations= with nosmt is refused for on: removing it would change more than SMT, and leaving
// it would leave SMT off.
func SetSMT(line string, on bool) (string, error) {
	fields := strings.Fields(line)
	if !on {
		if SMTOff(line) {
			return strings.Join(fields, " "), nil
		}
		return strings.Join(append(fields, "nosmt"), " "), nil
	}
	out := []string{}
	for _, f := range fields {
		if mitigationsNoSMT(f) {
			return "", fmt.Errorf("%s turns SMT off as well, and sets more than SMT, so it has to be changed by hand", f)
		}
		if !isNoSMT(f) {
			out = append(out, f)
		}
	}
	return strings.Join(out, " "), nil
}

// KeepSMT gives a new command line the words of the old one that turn SMT off, so rebuilding the
// line, as changing consoles does, never turns SMT back on by itself.
func KeepSMT(old, line string) string {
	out := strings.Fields(line)
	for _, f := range strings.Fields(old) {
		if (isNoSMT(f) || mitigationsNoSMT(f)) && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return strings.Join(out, " ")
}

// BoardID ties a recorded watchdog to this board. The same bytes are hashed in ZFSBootMenu's hook and
// the OS's boot, so this mustn't change alone. A cheap board may have nothing unique in these, and
// then another of the same model, with the same chip, looks the same (A-78).
func BoardID(dmiDir string) string {
	h := sha256.New()
	for _, f := range []string{"board_vendor", "board_name", "board_serial", "product_uuid"} {
		data, _ := os.ReadFile(filepath.Join(dmiDir, f))
		h.Write(data)
		h.Write([]byte("|\n"))
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

// ConsoleArgs gives the console= arguments, with the primary one last: ZFSBootMenu draws its
// menu on the last one, and the kernel sends some messages only there.
func ConsoleArgs(serial string, display bool, primary string) []string {
	var s, d []string
	if serial != "" {
		s = []string{"console=" + serial}
	}
	if display {
		d = []string{"console=tty0"}
	}
	if primary == "display" {
		return append(s, d...)
	}
	return append(d, s...)
}

// MenuConsoleArgs gives the boot menu's console= arguments: ConsoleArgs, except that a USB serial
// port (ttyUSB, ttyACM; serial is the console argument with its speed, as ConsoleArgs takes it), and a
// port this box does not have (PortPresent: a number it has no UART for, a mistyped name, a name carried
// in by a restore from another box), is left out and the menu is on the display (A-3870). The boot menu is its own kernel with no USB serial driver, and
// ZFSBootMenu draws on the LAST console= it is given: with a USB port there the menu's start-up fails
// and the box never boots (found on the reference box, 2026-11-27).
func MenuConsoleArgs(serial string, display bool, primary string) []string {
	port, _, _ := strings.Cut(serial, ",")
	if port != "" && (IsUSBSerialPort(port) || !PortPresent(port)) {
		return ConsoleArgs("", true, "display")
	}
	return ConsoleArgs(serial, display, primary)
}

// OSCmdline is every boot environment's kernel command line, held in a ZFS property.
// watchdog.handle_boot_enabled=0: the kernel must never feed a running timer by itself, or a
// hang between loading a driver and opening its device is never reset.
// memhp_default_state=online: a VM with memory hotplug on gets most of its memory as hotplugged
// devices, even at boot, and the kernel would leave them offline (A-103).
// loglevel=4: errors and worse reach the consoles, which show Flintwall's own boot steps instead
// (A-845); the kernel prints levels below the number, so 4 is err, as /system/console
// kernel-messages err, its default, sets once the core is up. Everything reaches the kernel's log.
func OSCmdline(consoles []string, arcMax int64) string {
	args := append([]string{}, consoles...)
	args = append(args, "loglevel=4", "panic=10", fmt.Sprintf("zfs.zfs_arc_max=%d", arcMax),
		"init_on_free=1", "module.sig_enforce=1", "watchdog.handle_boot_enabled=0", "memhp_default_state=online")
	return strings.Join(args, " ")
}

// ZBMCmdline is ZFSBootMenu's own command line, embedded in its EFI file. It holds no
// watchdog.stop_on_reboot=0: only a trial's EFI has that, so that a normal boot's kexec stops
// any timer the boot menu's kernel has running.
func ZBMCmdline(consoles []string, timeout int, heartbeats string) string {
	args := append([]string{"loglevel=4", "panic=10"}, consoles...)
	// The kernel feeds a timer the firmware left running, for as long as an operator sits at the menu.
	args = append(args, fmt.Sprintf("zbm.timeout=%d", timeout), "watchdog.handle_boot_enabled=1")
	if heartbeats != "" {
		args = append(args, heartbeats)
	}
	return strings.Join(args, " ")
}

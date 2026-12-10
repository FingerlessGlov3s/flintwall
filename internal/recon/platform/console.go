package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// The consoles and the boot menu are the kernel's command line and ZFSBootMenu's, which only the
// next boot reads. fw-platform console-set writes them, on the OS's ZFS property and in every boot
// menu file on every disk, and console-show reads back what is there (A-2430). The core plans a
// write only when what console-show reads differs from the config, and Verify reads it back again.

// consoleView is one command line's consoles, in the words fw-platform console-show uses.
type consoleView struct {
	Serial, Speed, DataBits, Parity, Flow string
	Display                               bool
	Primary                               string
}

// bootState is what the next boot is set to: the OS's command line, the stop bits (which ride on
// it), and the boot menu. It is comparable on purpose: equal means nothing to write.
type bootState struct {
	OS      consoleView
	Stop    string
	Menu    consoleView
	Timeout int
	Skip    bool
	// NoMenu is set by Actual when no boot menu file was found on any disk, and Split when the boot
	// menus disagree or one couldn't be read. Both are never set by Desired, so a state with either
	// is never equal to what is wanted, except that NoMenu leaves the menu out of the comparison
	// (a daemon on a machine with no boot partition could never satisfy it).
	NoMenu bool
	Split  string
	// Unread is set by Actual, and never by Desired, when fw-platform console-show gave no answer (it
	// reads the pools to find the boot partitions, so a failing zpool is one reason). What the next boot
	// is set to is then not known: it is not a difference to repair, and it is not an error that ends the
	// pass, which would stop every alarm of every subsystem being updated, the pool tool's among them.
	// Verify reports it as drift.
	Unread string
}

// consoleOp is the op's data: what console-set is to make the next boot.
type consoleOp struct{ Want bootState }

// defaultPort is what an empty serial-port means: the first built-in serial port the kernel has, else the
// first USB one, else ttyS0. A port found later never moves the console: a device with a CDC-ACM interface
// plugged in sorts as ttyACM0 before ttyS0, and the box's login would move to it at the next boot.
func (s *Subsystem) defaultPort() string {
	if p := s.cmdlineSerialPort(); p != "" {
		return p
	}
	return firstSerialPort(s.o.Sys)
}

// cmdlineSerialPort is the serial console the running kernel's command line names, which an empty
// serial-port keeps (A-4052): the install chose it, and a device plugged in later (a CDC-ACM
// adapter on a box with no built-in port sorts as the first port found) must not move the login. Empty
// when the line names none or can't be read, and then the first port found is the default as at install.
func (s *Subsystem) cmdlineSerialPort() string {
	for _, arg := range strings.Fields(read(s.cmdlinePath())) {
		if name, ok := strings.CutPrefix(arg, "console="); ok {
			name, _, _ = strings.Cut(name, ",")
			if serialDevice(name) {
				return name
			}
		}
	}
	return ""
}

// firstSerialPort reads /sys/class/tty for serial ports that are there (a driver, and a type other than 0),
// built-in ports (ttyS, ttyAMA and the like) before the USB ones (ttyUSB, ttyACM). The installer reads the
// same way (image/fwplatform), so an install that kept its first port is not rewritten.
func firstSerialPort(sys string) string {
	ttys, _ := filepath.Glob(filepath.Join(sys, "class", "tty", "tty*"))
	sort.Strings(ttys)
	var usb string
	for _, t := range ttys {
		name := filepath.Base(t)
		if !serialDevice(name) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(t, "device", "driver")); err != nil {
			continue
		}
		if strings.TrimSpace(read(filepath.Join(t, "type"))) == "0" {
			continue
		}
		if strings.HasPrefix(name, "ttyUSB") || strings.HasPrefix(name, "ttyACM") {
			if usb == "" {
				usb = name
			}
			continue
		}
		return name
	}
	if usb != "" {
		return usb
	}
	return "ttyS0"
}

// consoleAlerts raises an alarm for each serial console the kernel's command line names that has no device on
// this machine, as fw-consoles finds at boot: a USB adapter that is unplugged or has another number, or a port that
// was never there. There is no login on it, and the other consoles may be the ones missing too, so the core says it
// where /system/alarm, SNMP and the web show it.
func (s *Subsystem) consoleAlerts() []recon.Alert {
	line := strings.TrimSpace(read(s.cmdlinePath()))
	if line == "" {
		return nil
	}
	dev := s.o.Dev
	if dev == "" {
		dev = "/dev"
	}
	var out []recon.Alert
	seen := map[string]bool{}
	for _, arg := range strings.Fields(line) {
		name, ok := strings.CutPrefix(arg, "console=")
		if !ok {
			continue
		}
		name, _, _ = strings.Cut(name, ",")
		if !serialDevice(name) || seen[name] {
			continue
		}
		seen[name] = true
		// A node is not a port: the kernel makes nodes for the first few dozen built-in ports whether or not any
		// has a UART behind it, and the port's own type says 0 for one that has none (A-3870).
		_, err := os.Stat(filepath.Join(dev, name))
		if err == nil && strings.TrimSpace(read(filepath.Join(s.o.Sys, "class", "tty", name, "type"))) == "0" {
			err = os.ErrNotExist
		}
		if err != nil {
			out = append(out, recon.Alert{Kind: "console-missing:" + name, Severity: "error",
				Detail: fmt.Sprintf("the console %s is named on the kernel's command line, but this machine has no such device, so there is no login on it", name)})
		}
	}
	return out
}

// cmdlinePath is where the running kernel's command line is read: Options.Cmdline, or the proc directory's.
func (s *Subsystem) cmdlinePath() string {
	if s.o.Cmdline != "" {
		return s.o.Cmdline
	}
	return filepath.Join(s.o.Proc, "cmdline")
}

// serialDevice says whether a name is a serial port: tty, letters, digits. ttyS0 is, tty1 is the display's.
func serialDevice(name string) bool {
	rest, ok := strings.CutPrefix(name, "tty")
	if !ok {
		return false
	}
	i := 0
	for i < len(rest) && (rest[i] >= 'a' && rest[i] <= 'z' || rest[i] >= 'A' && rest[i] <= 'Z') {
		i++
	}
	if i == 0 || i == len(rest) {
		return false
	}
	for _, c := range rest[i:] {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// desiredBoot is the next boot the console's row asks for. A primary on a console that is off is
// the other console, as the default (serial) is the display on a box with no serial.
func (s *Subsystem) desiredBoot(r schema.EffRow) bootState {
	serialOn, displayOn := r.Get("serial").Bool(), r.Get("display").Bool()
	v := consoleView{Parity: "none", Flow: "none", DataBits: "8", Display: displayOn}
	stop := "1"
	if serialOn {
		v.Serial = r.Get("serial-port").Str()
		if v.Serial == "" {
			v.Serial = s.defaultPort()
		}
		v.Speed, v.DataBits, v.Parity, v.Flow = r.Get("serial-speed").Str(), r.Get("serial-data-bits").Str(), r.Get("serial-parity").Str(), r.Get("serial-flow-control").Str()
		stop = r.Get("serial-stop-bits").Str()
	}
	switch p := r.Get("primary").Str(); {
	case p == "display" && displayOn:
		v.Primary = "display"
	case serialOn:
		v.Primary = "serial"
	default:
		v.Primary = "display"
	}
	to := r.Get("boot-menu-timeout").Int()
	return bootState{OS: v, Stop: stop, Menu: s.menuViewOf(v), Timeout: int(to), Skip: !r.Get("boot-menu").Bool()}
}

// menuViewOf is the consoles the boot menu is given for the OS's consoles v. The boot menu is its own kernel
// with no USB serial driver, and ZFSBootMenu draws on the last console= it is given: a console with no device
// there stops the menu starting and the box never boots (found on the reference box, 2026-11-27). So a USB
// serial port, and a port this box does not have (A-3870), is left out of the menu's line, and the menu is on
// the display. fw-platform's MenuConsoleArgs does the same.
func (s *Subsystem) menuViewOf(v consoleView) consoleView {
	if v.Serial != "" && (strings.HasPrefix(v.Serial, "ttyUSB") || strings.HasPrefix(v.Serial, "ttyACM") || !s.portPresent(v.Serial)) {
		return consoleView{Parity: "none", Flow: "none", DataBits: "8", Display: true, Primary: "display"}
	}
	return v
}

// portPresent says whether /sys/class/tty has the serial port with a driver and a type other than 0.
func (s *Subsystem) portPresent(name string) bool {
	t := filepath.Join(s.o.Sys, "class", "tty", name)
	if _, err := os.Lstat(filepath.Join(t, "device", "driver")); err != nil {
		return false
	}
	return strings.TrimSpace(read(filepath.Join(t, "type"))) != "0" && read(filepath.Join(t, "type")) != ""
}

// defaultBoot is the console's defaults as the next boot: what an install with no console answers has.
func (s *Subsystem) defaultBoot() bootState {
	v := consoleView{Serial: s.defaultPort(), Speed: "115200", DataBits: "8", Parity: "none", Flow: "none", Display: true, Primary: "serial"}
	return bootState{OS: v, Stop: "1", Menu: s.menuViewOf(v), Timeout: 5}
}

// differsFromDefault names the first console setting that isn't the default, for a refusal. Empty
// when none is.
func (s *Subsystem) differsFromDefault(d bootState) string {
	def := s.defaultBoot()
	for _, c := range []struct {
		name string
		diff bool
	}{
		{"serial", (d.OS.Serial == "") != (def.OS.Serial == "")},
		{"serial-port", d.OS.Serial != def.OS.Serial && d.OS.Serial != ""},
		{"serial-speed", d.OS.Speed != def.OS.Speed && d.OS.Serial != ""},
		{"serial-data-bits", d.OS.DataBits != def.OS.DataBits && d.OS.Serial != ""},
		{"serial-parity", d.OS.Parity != def.OS.Parity && d.OS.Serial != ""},
		{"serial-stop-bits", d.Stop != def.Stop},
		{"serial-flow-control", d.OS.Flow != def.OS.Flow && d.OS.Serial != ""},
		{"display", d.OS.Display != def.OS.Display},
		{"primary", d.OS.Primary != def.OS.Primary},
		{"boot-menu", d.Skip != def.Skip},
		{"boot-menu-timeout", d.Timeout != def.Timeout},
	} {
		if c.diff {
			return c.name
		}
	}
	return ""
}

// errNoFWPlatformConsole is E-CONSOLE-3: the console's command-line settings can't be changed by a
// daemon with no fw-platform.
func errNoFWPlatformConsole(field string) error {
	return &schema.Problem{Severity: schema.SevError, Code: "E-CONSOLE-3", Path: system.ConsolePath, ID: schema.SingletonID, Field: field, Rule: "no-fw-platform",
		Message: field + " is on the kernel's command line or the boot menu's, which needs fw-platform to change, and this daemon has none (--fw-platform), so it can't take effect"}
}

// showReport is console-show's answer.
type showReport struct {
	OS         showView   `json:"os"`
	Line       string     `json:"line"`
	Menus      []showMenu `json:"menus"`
	Gone       []string   `json:"gone"`
	Unreadable []string   `json:"unreadable"`
}

type showView struct {
	Serial   string `json:"serial"`
	Speed    string `json:"speed"`
	DataBits string `json:"data-bits"`
	Parity   string `json:"parity"`
	Flow     string `json:"flow-control"`
	StopBits string `json:"stop-bits"`
	Display  bool   `json:"display"`
	Primary  string `json:"primary"`
}

type showMenu struct {
	showView
	Disk    string `json:"disk"`
	File    string `json:"file"`
	Timeout int    `json:"timeout"`
	Skip    bool   `json:"skip"`
	Trial   bool   `json:"trial"`
}

func (v showView) view() consoleView {
	return consoleView{Serial: v.Serial, Speed: v.Speed, DataBits: v.DataBits, Parity: v.Parity, Flow: v.Flow, Display: v.Display, Primary: v.Primary}
}

// consoleShowLimit is how long a read of the next boot may take.
var consoleShowLimit = 30 * time.Second

// readConsole asks fw-platform console-show.
func (s *Subsystem) readConsole(ctx context.Context) (showReport, error) {
	var rep showReport
	// It reads the pools and mounts every boot partition, so a pool tool that hangs hangs it: a pass
	// waits no longer than this for it, and what could not be read is drift (bootState.Unread).
	ctx, cancel := context.WithTimeout(ctx, consoleShowLimit)
	defer cancel()
	out, err := s.o.Exec(ctx, s.o.FWPlatform, "console-show")
	if err != nil {
		return rep, fmt.Errorf("%s console-show: %w: %s", s.o.FWPlatform, err, strings.TrimSpace(string(out)))
	}
	if err := json.Unmarshal(out, &rep); err != nil {
		return rep, fmt.Errorf("%s console-show said something that isn't its report: %w", s.o.FWPlatform, err)
	}
	return rep, nil
}

// actualBoot reads the next boot back. Menus that were armed for a trial are left out: a trial's own
// menu carries its timers, and is made a copy of the normal one when it ends.
func (s *Subsystem) actualBoot(rep showReport) bootState {
	st := bootState{OS: rep.OS.view(), Stop: rep.OS.StopBits}
	var first *showMenu
	var split []string
	for i := range rep.Menus {
		m := &rep.Menus[i]
		if m.Trial {
			continue
		}
		if first == nil {
			first = m
			continue
		}
		if m.view() != first.view() || m.Timeout != first.Timeout || m.Skip != first.Skip {
			split = append(split, fmt.Sprintf("%s %s differs from %s %s", m.Disk, m.File, first.Disk, first.File))
		}
	}
	if first == nil {
		st.NoMenu = true
	} else {
		st.Menu, st.Timeout, st.Skip = first.view(), first.Timeout, first.Skip
	}
	split = append(split, rep.Unreadable...)
	st.Split = strings.Join(split, "; ")
	return st
}

// bootDiffers says whether the next boot as read isn't the next boot wanted.
func bootDiffers(want, got bootState) bool {
	if got.Unread != "" {
		return false
	}
	if got.Split != "" {
		return true
	}
	if got.NoMenu {
		got.Menu, got.Timeout, got.Skip = want.Menu, want.Timeout, want.Skip
		got.NoMenu = false
	}
	got.Split = ""
	return want != got
}

// consoleArgs are console-set's arguments for a wanted state. With no serial the serial keys are
// still given, at their defaults, as console-set takes every key and ignores them.
func consoleArgs(w bootState) []string {
	yn := map[bool]string{true: "yes", false: "no"}
	serial, speed, data, parity, flow, stop := "none", "115200", "8", "none", "none", "1"
	if w.OS.Serial != "" {
		serial, speed, data, parity, flow, stop = w.OS.Serial, w.OS.Speed, w.OS.DataBits, w.OS.Parity, w.OS.Flow, w.Stop
	}
	return []string{"console-set", "serial=" + serial, "speed=" + speed, "data-bits=" + data, "parity=" + parity, "stop-bits=" + stop, "flow-control=" + flow,
		"display=" + yn[w.OS.Display], "primary=" + w.OS.Primary, "boot-menu=" + yn[!w.Skip], "timeout=" + strconv.Itoa(w.Timeout)}
}

func describeBoot(w bootState) string {
	var parts []string
	if w.OS.Serial != "" {
		parts = append(parts, fmt.Sprintf("%s at %s baud, %s data bits, parity %s, %s stop bits, flow control %s", w.OS.Serial, w.OS.Speed, w.OS.DataBits, w.OS.Parity, w.Stop, w.OS.Flow))
	}
	if w.OS.Display {
		parts = append(parts, "the display")
	}
	menu := fmt.Sprintf("the boot menu waits %d s", w.Timeout)
	if w.Timeout < 0 {
		menu = "the boot menu waits for a key for ever"
	}
	if w.Skip {
		menu = "the boot menu is not shown"
	}
	return strings.Join(parts, " and ") + ", " + w.OS.Primary + " primary, " + menu + ", from the next reboot"
}

// consoleWords are the console= arguments of a command line, in order.
func consoleWords(line string) []string {
	var out []string
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "console=") {
			out = append(out, f)
		}
	}
	return out
}

func stopWord(line string) string {
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, "flintwall.stopbits="); ok {
			return v
		}
	}
	return "1"
}

// consoleStatusCache keeps the last reading, so a status page that polls doesn't mount every boot
// partition each time. Actual and Verify never use it.
type consoleStatusCache struct {
	mu   sync.Mutex
	at   time.Time
	rep  showReport
	err  error
	have bool
}

const consoleStatusTTL = 15 * time.Second

func (s *Subsystem) cachedConsole(ctx context.Context) (showReport, error) {
	c := &s.cache
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.have && time.Since(c.at) < s.statusTTL {
		return c.rep, c.err
	}
	c.rep, c.err = s.readConsole(ctx)
	c.at, c.have = time.Now(), true
	return c.rep, c.err
}

func (s *Subsystem) forgetConsole() {
	s.cache.mu.Lock()
	s.cache.have = false
	s.cache.mu.Unlock()
}

// bootStatus adds the next boot's consoles to /system/console's status.
func (s *Subsystem) bootStatus(ctx context.Context, out map[string]any) {
	out["next-boot-consoles"], out["next-boot-stop-bits"], out["next-boot-menu"], out["reboot-pending"], out["boot-state"] = "", "", []string{}, "", ""
	if s.o.FWPlatform == "" {
		return
	}
	rep, err := s.cachedConsole(ctx)
	if err != nil {
		out["boot-state"] = err.Error()
		return
	}
	out["next-boot-consoles"] = strings.Join(consoleWords(rep.Line), " ")
	out["next-boot-stop-bits"] = rep.OS.StopBits
	menus := []string{}
	for _, m := range rep.Menus {
		shown := fmt.Sprintf("shown, waits %d s", m.Timeout)
		if m.Skip {
			shown = "not shown"
		}
		if m.Timeout == -1 && !m.Skip {
			shown = "shown, waits for a key for ever"
		}
		if m.Timeout < -1 && !m.Skip {
			shown = "shown, no wait set"
		}
		note := ""
		if m.Trial {
			note = " (armed for a trial)"
		}
		menus = append(menus, fmt.Sprintf("%s %s: %s, %s%s", m.Disk, m.File, shown, strings.Join(menuConsoles(m.showView), " "), note))
	}
	out["next-boot-menu"] = menus
	if running := read(s.cmdlinePath()); running != "" {
		out["reboot-pending"] = "no"
		if strings.Join(consoleWords(running), " ") != strings.Join(consoleWords(rep.Line), " ") || stopWord(running) != rep.OS.StopBits {
			out["reboot-pending"] = "yes"
		}
	}
	var problems []string
	for _, g := range rep.Gone {
		problems = append(problems, g+" isn't on this machine, so its boot menu isn't read")
	}
	problems = append(problems, rep.Unreadable...)
	if len(rep.Menus) == 0 && len(rep.Unreadable) == 0 {
		problems = append(problems, "no boot menu file was found on any disk")
	}
	if st := s.actualBoot(rep); st.Split != "" && len(rep.Unreadable) == 0 {
		problems = append(problems, "the boot menus disagree: "+st.Split)
	}
	out["boot-state"] = strings.Join(problems, "; ")
}

// menuConsoles are a menu's consoles as words, in order, the primary last.
func menuConsoles(v showView) []string {
	var s, d []string
	if v.Serial != "" {
		p := map[string]string{"none": "n", "even": "e", "odd": "o"}[v.Parity]
		r := ""
		if v.Flow == "hardware" {
			r = "r"
		}
		s = []string{"console=" + v.Serial + "," + v.Speed + p + v.DataBits + r}
	}
	if v.Display {
		d = []string{"console=tty0"}
	}
	if v.Primary == "display" {
		return append(s, d...)
	}
	return append(d, s...)
}

// ConsoleWarnings is W-CONSOLE-6, raised at commit when a serial-port the config names is not a port this
// box has (A-3870): a number it has no UART for, a mistyped name, a name carried in by an import or a
// restore from another box. A USB adapter may be plugged in later, so it is a warning and not a refusal. The
// OS's line keeps the name, so a login comes up when the port does; the boot menu's line leaves it out and the
// menu is on the display, so no setting can stop the box starting. Empty serial-port means the default, which
// is found on this box.
func (s *Subsystem) ConsoleWarnings(cfg *schema.Config) []schema.Problem {
	r, ok := cfg.Row(system.ConsolePath, schema.SingletonID)
	if !ok || !r.Flag("serial", true) {
		return nil
	}
	port := r.Get("serial-port").Str()
	if port == "" || s.portPresent(port) {
		return nil
	}
	return []schema.Problem{{Severity: schema.SevWarning, Code: "W-CONSOLE-6", Path: system.ConsolePath, ID: schema.SingletonID, Field: "serial-port", Rule: "port-not-here",
		Message: fmt.Sprintf("this box has no serial port %s (ports-found lists the ones it has), so there is no login on it until it appears; the boot menu stays on the display, and the kernel's line keeps the name", port)}}
}

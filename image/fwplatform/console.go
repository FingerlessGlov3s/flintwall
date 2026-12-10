package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/espmount"
)

// The consoles of /system/console as the kernel's command line and the boot menu's hold them.
// The command line is one ZFS property every boot environment inherits, and the boot menu's is
// in its EFI file on every disk, so a change needs no new image. console-set writes them, and
// console-show reads back what is there (A-2430).

// SerialSpec is one serial console. The kernel's console= argument holds the first five, as
// ttyS0,115200n8r. Stop is not in it: the kernel's console never takes a second stop bit, so it
// rides on the command line as flintwall.stopbits for the login's own use (stty), and says so.
type SerialSpec struct {
	Port   string // ttyS0
	Speed  int    // 115200
	Data   int    // 7 or 8
	Parity string // none, even or odd
	Flow   string // none or hardware
	Stop   int    // 1 or 2
}

var (
	// serialPortRe is a serial device. A name that is only digits is a virtual terminal, which is the display.
	serialPortRe = regexp.MustCompile(`^tty[A-Za-z]+[0-9]+$`)
	consoleArgRe = regexp.MustCompile(`^(tty[A-Za-z]+[0-9]+),([0-9]+)(?:([neo])([5-8])(r?))?$`)
	validSpeeds  = []int{9600, 19200, 38400, 57600, 115200}
)

// Arg is the kernel's console= value for the port.
func (s SerialSpec) Arg() string {
	p := map[string]string{"none": "n", "even": "e", "odd": "o"}[s.Parity]
	r := ""
	if s.Flow == "hardware" {
		r = "r"
	}
	return fmt.Sprintf("%s,%d%s%d%s", s.Port, s.Speed, p, s.Data, r)
}

// Validate refuses what the kernel or the login can't be given.
func (s SerialSpec) Validate() error {
	if !serialPortRe.MatchString(s.Port) {
		return fmt.Errorf("serial port %q should be a serial device such as ttyS0, ttyUSB0 or ttyACM0", s.Port)
	}
	ok := false
	for _, v := range validSpeeds {
		ok = ok || v == s.Speed
	}
	if !ok {
		return fmt.Errorf("serial speed %d should be 9600, 19200, 38400, 57600 or 115200", s.Speed)
	}
	if s.Data != 7 && s.Data != 8 {
		return fmt.Errorf("serial data bits %d should be 7 or 8", s.Data)
	}
	if s.Parity != "none" && s.Parity != "even" && s.Parity != "odd" {
		return fmt.Errorf("serial parity %q should be none, even or odd", s.Parity)
	}
	if s.Flow != "none" && s.Flow != "hardware" {
		return fmt.Errorf("serial flow control %q should be none or hardware", s.Flow)
	}
	if s.Stop != 1 && s.Stop != 2 {
		return fmt.Errorf("serial stop bits %d should be 1 or 2", s.Stop)
	}
	return nil
}

// ConsoleView is what a command line says about the consoles, in words the core compares.
// Serial is empty when there is no serial console.
type ConsoleView struct {
	Serial   string `json:"serial"`
	Speed    string `json:"speed"`
	DataBits string `json:"data-bits"`
	Parity   string `json:"parity"`
	Flow     string `json:"flow-control"`
	StopBits string `json:"stop-bits"`
	Display  bool   `json:"display"`
	Primary  string `json:"primary"` // serial or display; the last console= on the line
}

// MenuView is a boot menu's line: its consoles, and how long it waits.
type MenuView struct {
	ConsoleView
	Disk    string `json:"disk,omitempty"`
	File    string `json:"file,omitempty"`
	Timeout int    `json:"timeout"` // seconds; -1 waits for a key for ever; MenuNoTimeout if the line has none
	Skip    bool   `json:"skip"`    // zbm.skip: the menu is not shown
	Trial   bool   `json:"trial,omitempty"`
	// Line is the whole command line, for console-set to decide with, whether anything is to be written.
	Line string `json:"-"`
}

// ParseConsoles reads the consoles off a command line, as the kernel does: every console= is one,
// and the last is the primary. tty0 and tty1 are the display.
func ParseConsoles(line string) ConsoleView {
	v := ConsoleView{Parity: "none", Flow: "none", Speed: "", DataBits: "8", StopBits: "1"}
	if s := GetArg(line, "flintwall.stopbits"); s == "2" {
		v.StopBits = "2"
	}
	for _, f := range strings.Fields(line) {
		a, ok := strings.CutPrefix(f, "console=")
		if !ok {
			continue
		}
		if a == "tty0" || a == "tty1" {
			v.Display, v.Primary = true, "display"
			continue
		}
		m := consoleArgRe.FindStringSubmatch(a)
		v.Primary = "serial"
		if m == nil {
			// A console the kernel takes but this can't describe: its name, and the rest left empty.
			v.Serial, v.Speed = strings.SplitN(a, ",", 2)[0], ""
			continue
		}
		v.Serial, v.Speed = m[1], m[2]
		if m[3] != "" {
			v.Parity = map[string]string{"n": "none", "e": "even", "o": "odd"}[m[3]]
			v.DataBits = m[4]
		}
		if m[5] == "r" {
			v.Flow = "hardware"
		}
	}
	return v
}

// MenuNoTimeout is the Timeout of a boot menu line that has no zbm.timeout. -1 is a wait now: it waits
// for a key for ever (A-3052).
const MenuNoTimeout = -2

// ParseMenu reads a boot menu's line.
func ParseMenu(line string) MenuView {
	m := MenuView{ConsoleView: ParseConsoles(line), Timeout: MenuNoTimeout, Trial: IsTrialLine(line)}
	if t := GetArg(line, "zbm.timeout"); t != "" {
		if n, err := strconv.Atoi(t); err == nil {
			m.Timeout = n
		}
	}
	for _, f := range strings.Fields(line) {
		if f == "zbm.skip" {
			m.Skip = true
		}
	}
	// A menu that is not shown has zbm.timeout=0 (the boot menu lets a given zbm.timeout win over
	// zbm.skip, so the wait cannot stay there), and the wait it would have is kept in menuWaitKey.
	if m.Skip {
		if w, err := strconv.Atoi(GetArg(line, menuWaitKey)); err == nil && w >= -1 {
			m.Timeout = w
		}
	}
	return m
}

// IsTrialLine says whether a menu's line arms a trial: it names the boot environment to try.
func IsTrialLine(line string) bool { return GetArg(line, "zbm.prefer") != "" }

// SetConsoles gives a command line with its console= words replaced by consoles, at the place the
// first of them was, and everything else as it was.
func SetConsoles(line string, consoles []string) string {
	var out []string
	placed := false
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "console=") {
			if !placed {
				out = append(out, consoles...)
				placed = true
			}
			continue
		}
		out = append(out, f)
	}
	if !placed {
		out = append(out, consoles...)
	}
	return strings.Join(out, " ")
}

// setArgInPlace is SetArg that leaves a word where it is, so a line that already says it is not
// reordered, and so is not written to a boot partition for nothing. A new one goes last.
func setArgInPlace(line, key, value string) string {
	var out []string
	done := false
	for _, f := range strings.Fields(line) {
		if !strings.HasPrefix(f, key+"=") {
			out = append(out, f)
			continue
		}
		if value != "" && !done {
			out = append(out, key+"="+value)
			done = true
		}
	}
	if value != "" && !done {
		out = append(out, key+"="+value)
	}
	return strings.Join(out, " ")
}

// menuWaitKey carries the wait of a boot menu that is not shown. ZFSBootMenu 3.1.0 takes zbm.timeout
// before zbm.skip, so a skipped menu cannot keep its wait there: it has zbm.timeout=0, and the wait
// it will have again is this word, which nothing but Flintwall reads.
const menuWaitKey = "flintwall.menuwait"

// SetMenu gives a boot menu's line with its wait and whether it shows, and nothing else changed.
// Shown: zbm.timeout is the wait. Not shown: zbm.timeout=0 and zbm.skip, so the default boots at
// once, and the wait is kept in menuWaitKey for when the menu comes back.
func SetMenu(line string, timeout int, show bool) string {
	var out []string
	for _, f := range strings.Fields(line) {
		if f != "zbm.skip" {
			out = append(out, f)
		}
	}
	line = strings.Join(out, " ")
	if show {
		line = setArgInPlace(line, menuWaitKey, "")
		return setArgInPlace(line, "zbm.timeout", strconv.Itoa(timeout))
	}
	line = setArgInPlace(line, "zbm.timeout", "0")
	line = setArgInPlace(line, menuWaitKey, strconv.Itoa(timeout))
	return line + " zbm.skip"
}

// ConsoleSpec is everything console-set is asked to write.
type ConsoleSpec struct {
	Serial      *SerialSpec // nil: no serial console
	Display     bool
	Primary     string // serial or display
	BootMenu    bool
	MenuTimeout int
}

// Validate refuses a set of consoles that leaves no way in, or a primary that isn't enabled.
func (c ConsoleSpec) Validate() error {
	if c.Serial != nil {
		if err := c.Serial.Validate(); err != nil {
			return err
		}
	}
	if c.Serial == nil && !c.Display {
		return errors.New("serial and display are both off, which leaves no local console")
	}
	switch c.Primary {
	case "serial":
		if c.Serial == nil {
			return errors.New("primary is serial, but the serial console is off")
		}
	case "display":
		if !c.Display {
			return errors.New("primary is display, but the display console is off")
		}
	default:
		return fmt.Errorf("primary must be serial or display, not %q", c.Primary)
	}
	if c.MenuTimeout < -1 || c.MenuTimeout > 600 {
		return errors.New("boot menu timeout must be 0 to 600 seconds, or -1 to wait for a key for ever")
	}
	return nil
}

// consoleWords are the console= arguments for a spec, the primary last.
func (c ConsoleSpec) consoleWords() []string {
	serial := ""
	if c.Serial != nil {
		serial = c.Serial.Arg()
	}
	return ConsoleArgs(serial, c.Display, c.Primary)
}

// OSLine gives the OS's command line with the consoles of the spec and nothing else changed:
// loglevel, the ARC cap, nosmt and the records stay as they were.
func (c ConsoleSpec) OSLine(old string) string {
	line := SetConsoles(old, c.consoleWords())
	stop := ""
	if c.Serial != nil && c.Serial.Stop == 2 {
		stop = "2"
	}
	return setArgInPlace(line, "flintwall.stopbits", stop)
}

// PortPresent says whether this box has the serial port now: the kernel lists it in /sys/class/tty with a
// driver and a type other than 0, as firstSerialPort reads. A variable so a test can say which ports a
// box has. The boot menu's line names only a port that is there (A-3870): the menu draws on the last
// console= it is given, and one with no device stopped its start-up on the reference box.
var PortPresent = func(port string) bool { return SerialPortPresent("/sys", port) }

// SerialPortPresent is PortPresent for the /sys tree at sysDir.
func SerialPortPresent(sysDir, port string) bool {
	if !serialPortRe.MatchString(port) {
		return false
	}
	t := filepath.Join(sysDir, "class", "tty", port)
	if _, err := os.Lstat(filepath.Join(t, "device", "driver")); err != nil {
		return false
	}
	b, err := os.ReadFile(filepath.Join(t, "type"))
	return err == nil && strings.TrimSpace(string(b)) != "0"
}

// IsUSBSerialPort says whether a serial device is a USB adapter's (ttyUSB, ttyACM).
func IsUSBSerialPort(port string) bool {
	return strings.HasPrefix(port, "ttyUSB") || strings.HasPrefix(port, "ttyACM")
}

// menuConsoleWords are the console= arguments of the boot menu's line. The boot menu is its own
// kernel with no USB serial driver, and ZFSBootMenu draws on the LAST console= it is given: a USB
// port there is a device that never appears, the menu's start-up fails ("/dev/ttyUSB0: No such file
// or directory") and the box never boots (found on the reference box, 2026-11-27). So a USB serial
// port is left out of the menu's line altogether, and the menu is on the display, whatever the
// primary console of the OS is.
func (c ConsoleSpec) menuConsoleWords() []string {
	serial := ""
	if c.Serial != nil {
		serial = c.Serial.Arg()
	}
	return MenuConsoleArgs(serial, c.Display, c.Primary)
}

// MenuLine gives a boot menu's line with the consoles and the wait of the spec.
func (c ConsoleSpec) MenuLine(old string) string {
	return SetMenu(SetConsoles(old, c.menuConsoleWords()), c.MenuTimeout, c.BootMenu)
}

// ParseConsoleSet reads console-set's key=value arguments. Every key is required, so that no
// answer is made up for one that was left out.
func ParseConsoleSet(args []string) (ConsoleSpec, error) {
	kv := map[string]string{}
	for _, a := range args {
		k, v, ok := strings.Cut(a, "=")
		if !ok || k == "" {
			return ConsoleSpec{}, fmt.Errorf("%q should be key=value", a)
		}
		kv[k] = v
	}
	need := []string{"serial", "speed", "data-bits", "parity", "stop-bits", "flow-control", "display", "primary", "boot-menu", "timeout"}
	for _, k := range need {
		if _, ok := kv[k]; !ok {
			return ConsoleSpec{}, fmt.Errorf("%s is missing: console-set takes %s", k, strings.Join(need, " "))
		}
	}
	for k := range kv {
		found := false
		for _, n := range need {
			found = found || n == k
		}
		if !found {
			return ConsoleSpec{}, fmt.Errorf("%s isn't something console-set takes", k)
		}
	}
	var c ConsoleSpec
	var err error
	if c.Display, err = parseYesNo(kv["display"]); err != nil {
		return c, fmt.Errorf("display: %w", err)
	}
	if c.BootMenu, err = parseYesNo(kv["boot-menu"]); err != nil {
		return c, fmt.Errorf("boot-menu: %w", err)
	}
	if c.MenuTimeout, err = strconv.Atoi(kv["timeout"]); err != nil {
		return c, fmt.Errorf("timeout: %w", err)
	}
	c.Primary = kv["primary"]
	if kv["serial"] != "none" {
		s := &SerialSpec{Port: kv["serial"], Parity: kv["parity"], Flow: kv["flow-control"]}
		for k, dst := range map[string]*int{"speed": &s.Speed, "data-bits": &s.Data, "stop-bits": &s.Stop} {
			if *dst, err = strconv.Atoi(kv[k]); err != nil {
				return c, fmt.Errorf("%s: %w", k, err)
			}
		}
		c.Serial = s
	}
	return c, c.Validate()
}

// bootMenuFiles are the boot menu's files on a boot partition: the fallback path's copy and the
// entry's, which the firmware starts, then the trial's and previous menus, which are copies of a
// normal menu between trials. The order is the order they are written in, so at every moment one of
// the first two is a menu the firmware can start.
func bootMenuFiles(copies bool) []string {
	files := []string{fallback, "EFI/ZBM/ZFSBOOTMENU.EFI"}
	if copies {
		files = append(files, "EFI/ZBM/PREVIOUS.EFI", "EFI/ZBM/TRIAL.EFI")
	}
	return files
}

// readOSLine reads the command line property every boot environment inherits.
func readOSLine(l *Log) (string, error) {
	old, err := l.Output("zfs", "get", "-H", "-o", "value", "org.zfsbootmenu:commandline", poolName+"/ROOT")
	if err != nil {
		return "", err
	}
	if old = strings.TrimSpace(old); old == "" || old == "-" {
		return "", fmt.Errorf("%s/ROOT has no org.zfsbootmenu:commandline, so there's no command line to read or change", poolName)
	}
	return old, nil
}

// cmdConsoleSet writes the consoles and the boot menu for the next boot: the OS's line in its
// property, and the menu's line in every boot menu file on every disk. Each file is written whole
// and renamed into place, and nothing is written that already says it. A trial that is
// armed, TRIAL.EFI with a boot environment named in it, is left as it is: the trial's own timers
// are in it, and the menu is made a copy of the normal one when the trial ends.
func cmdConsoleSet(a []string) error {
	spec, err := ParseConsoleSet(a)
	if err != nil {
		return fmt.Errorf("usage: fw-platform console-set serial=<ttyS0|none> speed= data-bits= parity= stop-bits= flow-control= display=<yes|no> primary=<serial|display> boot-menu=<yes|no> timeout=<seconds>: %w", err)
	}
	l := NewLog("")
	old, err := readOSLine(l)
	if err != nil {
		return err
	}
	changed := false
	if line := spec.OSLine(old); line != old {
		if err := l.Run("zfs", "set", "org.zfsbootmenu:commandline="+line, poolName+"/ROOT"); err != nil {
			return err
		}
		changed = true
	}
	// Nothing is mounted read-write when every menu already says it, as a core that starts and applies
	// its config again would otherwise do at every boot.
	n, armed := 0, 0
	if rep, err := readConsoleReport(&Log{w: io.Discard}); err != nil || menusNeedWriting(rep, spec.MenuLine) {
		n, armed, err = rewriteBootMenusFiles(l, true, spec.MenuLine)
		if err != nil {
			return err
		}
	}
	if armed > 0 {
		l.Say("a trial is armed on %d disk(s), so its menu is left as it is", armed)
	}
	if !changed && n == 0 {
		fmt.Println("The consoles and the boot menu are already as asked.")
		return nil
	}
	fmt.Println("Takes effect at the next reboot: kernel messages, the boot menu, and which consoles offer a login.")
	return nil
}

// menusNeedWriting says whether any boot menu in a report would change.
func menusNeedWriting(rep ConsoleReport, change func(string) string) bool {
	for _, m := range rep.Menus {
		if _, what := planMenuWrite(m.Line, change); what == menuWrite {
			return true
		}
	}
	return len(rep.Unreadable) > 0
}

// ConsoleReport is what console-show prints: the OS's command line, and every boot menu there is.
type ConsoleReport struct {
	OS    ConsoleView `json:"os"`
	Line  string      `json:"line"`
	Menus []MenuView  `json:"menus"`
	// Gone are pool disks this machine doesn't have, so there is no menu to read on them.
	Gone []string `json:"gone,omitempty"`
	// Unreadable are boot partitions that couldn't be read, one sentence each. What the menu holds
	// there isn't known, which the core says rather than guesses.
	Unreadable []string `json:"unreadable,omitempty"`
}

// readConsoleReport reads the OS's command line and every boot menu, under the boot partitions' lock.
// Its mounts are read-only.
func readConsoleReport(l *Log) (ConsoleReport, error) {
	old, err := readOSLine(l)
	if err != nil {
		return ConsoleReport{}, err
	}
	rep := ConsoleReport{OS: ParseConsoles(old), Line: old, Menus: []MenuView{}}
	members, err := poolMembers(l)
	if err != nil {
		return rep, err
	}
	unlock, err := lockESPs("console-show")
	if err != nil {
		return rep, err
	}
	defer unlock()
	for _, disk := range poolDisks(members) {
		if !diskHere(disk) {
			rep.Gone = append(rep.Gone, disk)
			continue
		}
		dir, un, err := mountESPAt(l, disk, false)
		if err != nil {
			rep.Unreadable = append(rep.Unreadable, disk+": the boot partition can't be mounted: "+err.Error())
			continue
		}
		for _, f := range bootMenuFiles(true) {
			line, err := EFICmdline(filepath.Join(dir, filepath.FromSlash(f)))
			if err != nil || !strings.Contains(line, "zbm.timeout=") {
				continue // not there, or not ours
			}
			m := ParseMenu(line)
			m.Disk, m.File, m.Line = disk, f, line
			rep.Menus = append(rep.Menus, m)
		}
		un()
	}
	return rep, nil
}

// cmdConsoleShow reads back what the property and the boot menus hold, as JSON. The mounts it makes
// are not echoed.
func cmdConsoleShow() error {
	rep, err := readConsoleReport(&Log{w: io.Discard})
	if err != nil {
		return err
	}
	b, err := json.Marshal(rep)
	if err != nil {
		return err
	}
	fmt.Println(string(b))
	return nil
}

// firstSerialPort is the first serial port the kernel has, which an empty serial-port means: a
// device in /sys/class/tty with a driver and a type, other than a virtual terminal. Built-in ports
// come before USB ones (ttyUSB, ttyACM), so a device plugged in later never becomes the default
// TtyS0 if there is none, as an install's default is. The core reads the same way
// (internal/recon/platform).
func firstSerialPort(sysDir string) string {
	ttys, _ := filepath.Glob(filepath.Join(sysDir, "class", "tty", "tty*"))
	sort.Strings(ttys)
	usb := ""
	for _, t := range ttys {
		name := filepath.Base(t)
		if !serialPortRe.MatchString(name) {
			continue
		}
		if _, err := os.Lstat(filepath.Join(t, "device", "driver")); err != nil {
			continue
		}
		if b, _ := os.ReadFile(filepath.Join(t, "type")); strings.TrimSpace(string(b)) == "0" {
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

// ConsoleRow is the first config's /system/console row, for a box installed with consoles other than
// the defaults: only the fields that differ from the defaults, so an install with the defaults has no
// row, and the core taking over leaves the consoles it was installed with. Without it the core's
// first commit would write the defaults over an install's serial port. menu may be nil, when the boot
// menu couldn't be read.
func ConsoleRow(osLine string, menu *MenuView, firstPort string) *firstRow {
	v := ParseConsoles(osLine)
	f := map[string]any{}
	if v.Serial == "" {
		f["serial"] = false
	} else {
		if v.Serial != firstPort {
			f["serial-port"] = v.Serial
		}
		for k, c := range map[string][2]string{"serial-speed": {v.Speed, "115200"}, "serial-data-bits": {v.DataBits, "8"}, "serial-parity": {v.Parity, "none"},
			"serial-stop-bits": {v.StopBits, "1"}, "serial-flow-control": {v.Flow, "none"}} {
			if c[0] != "" && c[0] != c[1] {
				f[k] = c[0]
			}
		}
	}
	if !v.Display {
		f["display"] = false
	}
	// Serial is the default primary, and means the display when serial is off.
	if v.Serial != "" && v.Primary == "display" {
		f["primary"] = "display"
	}
	if menu != nil {
		if menu.Skip {
			f["boot-menu"] = false
		}
		if menu.Timeout != MenuNoTimeout && menu.Timeout != 5 {
			f["boot-menu-timeout"] = menu.Timeout
		}
	}
	if len(f) == 0 {
		return nil
	}
	return &firstRow{Path: "/system/console", Fields: f}
}

// What planMenuWrite decides for one boot menu file.
const (
	menuWrite = iota // the line changes, so the file is written
	menuSame         // the line already says it, so the file is left alone
	menuArmed        // a trial is armed in it, so it is left alone
)

// planMenuWrite is what to do with one file whose command line is line: write the changed one, leave
// one that already says it, and leave an armed trial, whose own timers are in it.
func planMenuWrite(line string, change func(string) string) (string, int) {
	if IsTrialLine(line) {
		return line, menuArmed
	}
	if next := change(line); next != line {
		return next, menuWrite
	}
	return line, menuSame
}

// rewriteBootMenusFiles changes the command line of our boot menu on every disk in the pool, in
// the order bootMenuFiles gives. A file that isn't ours, such as another system's fallback path,
// is left alone, as is a line the change leaves as it is, and an armed trial. It returns how many
// files it wrote and how many armed trials it left.
func rewriteBootMenusFiles(l *Log, copies bool, change func(string) string) (written, armed int, err error) {
	members, err := poolMembers(l)
	if err != nil {
		return 0, 0, err
	}
	unlock, err := lockESPs("rewrite the boot menus")
	if err != nil {
		return 0, 0, err
	}
	defer unlock()
	for _, disk := range poolDisks(members) {
		if !diskHere(disk) {
			l.Say("%s isn't on this machine, so its boot menu is left as it is", disk)
			continue
		}
		dir := "/run/flintwall/esp-rewrite"
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return written, armed, err
		}
		if err := l.Run("mount", "-t", "vfat", "-o", espmount.Options(""), PartDevice(disk, 1), dir); err != nil {
			return written, armed, err
		}
		// The fallback path first and the entry's path second: each is written whole (renamed into
		// place), and at every moment between them one of the two is a menu the firmware can start.
		for _, f := range bootMenuFiles(copies) {
			path := filepath.Join(dir, f)
			line, err := EFICmdline(path)
			if err != nil || !strings.Contains(line, "zbm.timeout=") {
				continue
			}
			next, what := planMenuWrite(line, change)
			if what == menuArmed {
				armed++
			}
			if what != menuWrite {
				continue
			}
			if err := SetEFICmdline(path, path, next); err != nil {
				_ = l.Run("umount", dir)
				return written, armed, err
			}
			written++
		}
		_ = l.Run("sync")
		if err := l.Run("umount", dir); err != nil {
			return written, armed, err
		}
	}
	return written, armed, nil
}

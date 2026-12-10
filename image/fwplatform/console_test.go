package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const osBase = "console=tty0 console=ttyS0,115200n8 loglevel=4 panic=10 zfs.zfs_arc_max=123 init_on_free=1 flintwall.pool=42 flintwall.watchdog=iTCO_wdt@abc nosmt"
const menuBase = "loglevel=4 panic=10 console=tty0 console=ttyS0,115200n8 zbm.timeout=5 watchdog.handle_boot_enabled=1 flintwall.pool=42"

func spec(args ...string) ConsoleSpec {
	base := map[string]string{"serial": "ttyS0", "speed": "115200", "data-bits": "8", "parity": "none", "stop-bits": "1",
		"flow-control": "none", "display": "yes", "primary": "serial", "boot-menu": "yes", "timeout": "5"}
	for _, a := range args {
		k, v, _ := strings.Cut(a, "=")
		base[k] = v
	}
	var in []string
	for k, v := range base {
		in = append(in, k+"="+v)
	}
	c, err := ParseConsoleSet(in)
	if err != nil {
		panic(err)
	}
	return c
}

// Every setting reaches the line in the kernel's own spelling, and nothing else on the line moves.
func TestConsoleSetWritesEachSetting(t *testing.T) {
	for _, c := range []struct {
		name     string
		args     []string
		os, menu string
	}{
		{"as installed", nil, osBase, menuBase},
		{"speed", []string{"speed=9600"},
			"console=tty0 console=ttyS0,9600n8 loglevel=4 panic=10 zfs.zfs_arc_max=123 init_on_free=1 flintwall.pool=42 flintwall.watchdog=iTCO_wdt@abc nosmt",
			"loglevel=4 panic=10 console=tty0 console=ttyS0,9600n8 zbm.timeout=5 watchdog.handle_boot_enabled=1 flintwall.pool=42"},
		{"parity even, 7 bits, hardware flow", []string{"parity=even", "data-bits=7", "flow-control=hardware"},
			"console=tty0 console=ttyS0,115200e7r loglevel=4 panic=10 zfs.zfs_arc_max=123 init_on_free=1 flintwall.pool=42 flintwall.watchdog=iTCO_wdt@abc nosmt",
			"loglevel=4 panic=10 console=tty0 console=ttyS0,115200e7r zbm.timeout=5 watchdog.handle_boot_enabled=1 flintwall.pool=42"},
		{"parity odd, 8 bits", []string{"parity=odd"}, strings.Replace(osBase, "n8", "o8", 1), strings.Replace(menuBase, "n8", "o8", 1)},
		{"two stop bits ride on the OS line only", []string{"stop-bits=2"}, osBase + " flintwall.stopbits=2", menuBase},
		{"display primary", []string{"primary=display"},
			"console=ttyS0,115200n8 console=tty0 loglevel=4 panic=10 zfs.zfs_arc_max=123 init_on_free=1 flintwall.pool=42 flintwall.watchdog=iTCO_wdt@abc nosmt",
			"loglevel=4 panic=10 console=ttyS0,115200n8 console=tty0 zbm.timeout=5 watchdog.handle_boot_enabled=1 flintwall.pool=42"},
		{"menu timeout", []string{"timeout=30"}, osBase, strings.Replace(menuBase, "zbm.timeout=5", "zbm.timeout=30", 1) + ""},
		{"menu not shown", []string{"boot-menu=no"}, osBase, strings.Replace(menuBase, "zbm.timeout=5", "zbm.timeout=0", 1) + " flintwall.menuwait=5 zbm.skip"},
		{"display off", []string{"display=no"}, "console=ttyS0,115200n8 loglevel=4 panic=10 zfs.zfs_arc_max=123 init_on_free=1 flintwall.pool=42 flintwall.watchdog=iTCO_wdt@abc nosmt",
			"loglevel=4 panic=10 console=ttyS0,115200n8 zbm.timeout=5 watchdog.handle_boot_enabled=1 flintwall.pool=42"},
		{"serial off", []string{"serial=none", "primary=display"}, "console=tty0 loglevel=4 panic=10 zfs.zfs_arc_max=123 init_on_free=1 flintwall.pool=42 flintwall.watchdog=iTCO_wdt@abc nosmt",
			"loglevel=4 panic=10 console=tty0 zbm.timeout=5 watchdog.handle_boot_enabled=1 flintwall.pool=42"},
		{"a USB port is on the OS's line only: the boot menu has no USB serial driver", []string{"serial=ttyUSB1"}, strings.Replace(osBase, "ttyS0", "ttyUSB1", 1), "loglevel=4 panic=10 console=tty0 zbm.timeout=5 watchdog.handle_boot_enabled=1 flintwall.pool=42"},
		{"another built-in port", []string{"serial=ttyS1"}, strings.Replace(osBase, "ttyS0", "ttyS1", 1), strings.Replace(menuBase, "ttyS0", "ttyS1", 1)},
	} {
		sp := spec(c.args...)
		if got := sp.OSLine(osBase); strings.Join(strings.Fields(got), " ") != strings.Join(strings.Fields(c.os), " ") {
			t.Errorf("%s: the OS's line is\n %s\nwant\n %s", c.name, got, c.os)
		}
		if got := sp.MenuLine(menuBase); got != c.menu {
			t.Errorf("%s: the menu's line is\n %s\nwant\n %s", c.name, got, c.menu)
		}
	}
}

// What was written reads back as what was asked, from the line alone: the control for the
// writer, which could otherwise agree with a reader that is wrong in the same way.
func TestConsoleReadBackMatchesWhatWasWritten(t *testing.T) {
	sp := spec("speed=57600", "parity=even", "data-bits=7", "flow-control=hardware", "stop-bits=2", "primary=display", "timeout=12", "boot-menu=no")
	os := ParseConsoles(sp.OSLine(osBase))
	want := ConsoleView{Serial: "ttyS0", Speed: "57600", DataBits: "7", Parity: "even", Flow: "hardware", StopBits: "2", Display: true, Primary: "display"}
	if os != want {
		t.Errorf("the OS's line reads back as %+v, want %+v", os, want)
	}
	m := ParseMenu(sp.MenuLine(menuBase))
	if m.Serial != "ttyS0" || m.Speed != "57600" || m.Parity != "even" || m.DataBits != "7" || m.Flow != "hardware" ||
		m.Primary != "display" || m.Timeout != 12 || !m.Skip || !m.Display {
		t.Errorf("the menu's line reads back as %+v", m)
	}
	// The control: a menu that is shown, and one with no serial at all, read back as they are.
	m = ParseMenu(spec().MenuLine(menuBase))
	if m.Skip || m.Timeout != 5 || m.Primary != "serial" {
		t.Errorf("a shown menu reads back as %+v", m)
	}
	m = ParseMenu("console=tty0 zbm.timeout=3")
	if m.Serial != "" || m.Primary != "display" || m.Timeout != 3 {
		t.Errorf("a display-only menu reads back as %+v", m)
	}
	if ParseMenu("console=tty0").Timeout != MenuNoTimeout {
		t.Error("a line with no timeout reads as one")
	}
}

// A line that already says it is left as it is, which is what keeps console-set from writing a
// boot partition for nothing.
func TestConsoleSetIsIdempotent(t *testing.T) {
	sp := spec("speed=9600", "boot-menu=no", "stop-bits=2")
	o := sp.OSLine(osBase)
	m := sp.MenuLine(menuBase)
	if sp.OSLine(o) != o || sp.MenuLine(m) != m {
		t.Errorf("a second pass changes the lines:\n%s\n%s", sp.OSLine(o), sp.MenuLine(m))
	}
	if spec().OSLine(osBase) != osBase || spec().MenuLine(menuBase) != menuBase {
		t.Error("the settings the box was installed with change its lines")
	}
	// Putting stop-bits back to 1 removes the word, and menu back to shown removes zbm.skip.
	back := spec().OSLine(o)
	if strings.Contains(back, "stopbits") || strings.Contains(spec().MenuLine(m), "zbm.skip") {
		t.Errorf("not put back: %s | %s", back, spec().MenuLine(m))
	}
}

// A boot menu that is not shown must have zbm.timeout=0: ZFSBootMenu 3.1.0 takes zbm.timeout before
// zbm.skip, so a kept wait would show the countdown. The wait it will have again is read back, and put
// back byte for byte when the menu is shown again.
func TestMenuOffIsTimeoutZero(t *testing.T) {
	m := spec("boot-menu=no", "timeout=7").MenuLine(menuBase)
	if GetArg(m, "zbm.timeout") != "0" || !strings.Contains(m, " zbm.skip") {
		t.Fatalf("a skipped menu must have zbm.timeout=0 and zbm.skip: %s", m)
	}
	v := ParseMenu(m)
	if !v.Skip || v.Timeout != 7 {
		t.Errorf("read back skip=%v wait=%d, want true and 7", v.Skip, v.Timeout)
	}
	if got := spec("timeout=5").MenuLine(m); got != menuBase {
		t.Errorf("shown again is not the original line: %s, want %s", got, menuBase)
	}
	// Control: a shown menu keeps its wait and has neither word.
	if s := spec("timeout=7").MenuLine(menuBase); GetArg(s, "zbm.timeout") != "7" || strings.Contains(s, "skip") || strings.Contains(s, "menuwait") {
		t.Errorf("a shown menu: %s", s)
	}
}

// Refusals, each next to the same arguments with the fault put right.
func TestConsoleSetRefusals(t *testing.T) {
	good := []string{"serial=ttyS0", "speed=115200", "data-bits=8", "parity=none", "stop-bits=1", "flow-control=none", "display=yes", "primary=serial", "boot-menu=yes", "timeout=5"}
	if _, err := ParseConsoleSet(good); err != nil {
		t.Fatalf("control: %v", err)
	}
	with := func(k, v string) []string {
		var out []string
		for _, a := range good {
			if strings.HasPrefix(a, k+"=") {
				a = k + "=" + v
			}
			out = append(out, a)
		}
		return out
	}
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"a speed the login can't use", with("speed", "12345"), "serial speed"},
		{"6 data bits", with("data-bits", "6"), "data bits"},
		{"mark parity", with("parity", "mark"), "parity"},
		{"3 stop bits", with("stop-bits", "3"), "stop bits"},
		{"software flow control", with("flow-control", "software"), "flow control"},
		{"the display's own name as a port", with("serial", "tty1"), "serial device"},
		{"a path as a port", with("serial", "../ttyS0"), "serial device"},
		{"a port with a space", with("serial", "ttyS0 console=tty0"), "serial device"},
		{"an unknown primary", with("primary", "both"), "primary"},
		{"a wait below -1", with("timeout", "-2"), "0 to 600"},
		{"too long a wait", with("timeout", "601"), "0 to 600"},
		{"no console at all", append(with("serial", "none"), "display=no"), "no local console"},
		{"primary serial with serial off", with("serial", "none"), "primary is serial"},
		{"a key left out", good[1:], "serial is missing"},
		{"a key it doesn't take", append(append([]string{}, good...), "loglevel=7"), "isn't something"},
		{"not key=value", append(append([]string{}, good...), "oops"), "key=value"},
	} {
		args := c.args
		if c.name == "no console at all" {
			args = nil
			for _, a := range good {
				switch {
				case a == "serial=ttyS0":
					a = "serial=none"
				case a == "display=yes":
					a = "display=no"
				}
				args = append(args, a)
			}
		}
		_, err := ParseConsoleSet(args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", c.name, err, c.want)
		}
	}
}

// 7 data bits with no parity is a line the kernel takes, and so is 8 with parity.
func TestConsoleKernelSpellings(t *testing.T) {
	for _, c := range []struct {
		s    SerialSpec
		want string
	}{
		{SerialSpec{"ttyS0", 115200, 8, "none", "none", 1}, "ttyS0,115200n8"},
		{SerialSpec{"ttyS1", 9600, 7, "none", "hardware", 1}, "ttyS1,9600n7r"},
		{SerialSpec{"ttyACM0", 115200, 8, "none", "none", 1}, "ttyACM0,115200n8"},
		{SerialSpec{"ttyUSB0", 38400, 8, "odd", "none", 2}, "ttyUSB0,38400o8"},
		{SerialSpec{"ttyS0", 19200, 7, "even", "hardware", 1}, "ttyS0,19200e7r"},
	} {
		if got := c.s.Arg(); got != c.want {
			t.Errorf("%+v: %s, want %s", c.s, got, c.want)
		}
		v := ParseConsoles("console=" + c.want)
		if v.Serial != c.s.Port || v.Parity != c.s.Parity || v.Flow != c.s.Flow || v.DataBits != "8" && v.DataBits != "7" {
			t.Errorf("%s reads back as %+v", c.want, v)
		}
	}
}

// Only the first of two copies of console= is where the new ones go, and words that merely look
// like console= don't count.
func TestSetConsolesKeepsPlace(t *testing.T) {
	got := SetConsoles("a console=x b console=y c myconsole=z", []string{"console=1", "console=2"})
	if got != "a console=1 console=2 b c myconsole=z" {
		t.Error(got)
	}
	if SetConsoles("a b", []string{"console=1"}) != "a b console=1" {
		t.Error("none to replace")
	}
}

// A box installed with the defaults has no console row in its first config, so nothing about it
// changes, and one installed with other consoles has them, so the core taking over keeps them.
func TestFirstConfigKeepsTheInstalledConsoles(t *testing.T) {
	menu := func(line string) *MenuView { m := ParseMenu(line); return &m }
	if r := ConsoleRow(osBase, menu(menuBase), "ttyS0"); r != nil {
		t.Errorf("the defaults have a row: %+v", r)
	}
	r := ConsoleRow("console=ttyS1,9600e7r console=tty0 loglevel=4 flintwall.stopbits=2", menu("console=ttyS1,9600e7r console=tty0 zbm.timeout=9 zbm.skip"), "ttyS0")
	if r == nil || r.Path != "/system/console" {
		t.Fatalf("no row: %+v", r)
	}
	want := map[string]any{"serial-port": "ttyS1", "serial-speed": "9600", "serial-data-bits": "7", "serial-parity": "even",
		"serial-stop-bits": "2", "serial-flow-control": "hardware", "primary": "display", "boot-menu": false, "boot-menu-timeout": 9}
	if len(r.Fields) != len(want) {
		t.Errorf("fields %v, want %v", r.Fields, want)
	}
	for k, v := range want {
		if r.Fields[k] != v {
			t.Errorf("%s is %v, want %v", k, r.Fields[k], v)
		}
	}
	// No serial: serial is off, and nothing else of serial is said. The first port found is not asked for.
	if r := ConsoleRow("console=tty0 loglevel=4", nil, "ttyS0"); r == nil || len(r.Fields) != 1 || r.Fields["serial"] != false {
		t.Errorf("no serial: %+v", r)
	}
	if r := ConsoleRow("console=tty0 console=ttyS2,115200n8", nil, "ttyS2"); r != nil {
		t.Errorf("the first port found is the default, but there is a row: %+v", r)
	}
	// The row lands in the config, and without it the config is as it was.
	with, err := FirstConfigWith("none", "fw", "none", nil, r2())
	if err != nil || !strings.Contains(string(with), `"/system/console"`) || !strings.Contains(string(with), `"serial-speed": "9600"`) {
		t.Errorf("%v %s", err, with)
	}
	plain, _ := FirstConfig("none", "fw", "none", nil)
	none, _ := FirstConfigWith("none", "fw", "none", nil, nil)
	if string(plain) != string(none) || strings.Contains(string(plain), "/system/console") {
		t.Error("no row changes the config")
	}
}

func r2() *firstRow {
	return ConsoleRow("console=ttyS1,9600n8 console=tty0", nil, "ttyS0")
}

// A menu file is written only when its line changes, and never while a trial is armed in it. The
// controls: the same change is written to a normal menu, and to a trial's once it is no longer armed.
func TestMenuWritePlan(t *testing.T) {
	sp := spec("speed=9600")
	if next, what := planMenuWrite(menuBase, sp.MenuLine); what != menuWrite || !strings.Contains(next, "ttyS0,9600n8") {
		t.Errorf("a normal menu: %d %s", what, next)
	}
	same := spec().MenuLine(menuBase)
	if _, what := planMenuWrite(same, spec().MenuLine); what != menuSame {
		t.Errorf("a menu that already says it: %d", what)
	}
	armed := menuBase + " watchdog.stop_on_reboot=0 zbm.prefer=zroot/ROOT/fw-1.1.0!"
	if next, what := planMenuWrite(armed, sp.MenuLine); what != menuArmed || next != armed {
		t.Errorf("an armed trial: %d %s", what, next)
	}
	unarmed := menuBase + " iTCO_wdt.heartbeat=60"
	if _, what := planMenuWrite(unarmed, sp.MenuLine); what != menuWrite {
		t.Errorf("a trial's menu between trials, a copy of the normal one: %d", what)
	}
}

// Nothing is mounted for writing when every menu says it already, and a menu that differs, or one
// that could not be read, brings the write back. The control is the same report with one line changed.
func TestNoWriteMountWhenMenusAlreadySayIt(t *testing.T) {
	sp := spec("speed=9600")
	same := ConsoleReport{Menus: []MenuView{{Line: sp.MenuLine(menuBase)}, {Line: sp.MenuLine(menuBase)}}}
	if menusNeedWriting(same, sp.MenuLine) {
		t.Error("menus that say it need writing")
	}
	one := ConsoleReport{Menus: []MenuView{{Line: sp.MenuLine(menuBase)}, {Line: menuBase}}}
	if !menusNeedWriting(one, sp.MenuLine) {
		t.Error("a menu that differs needs no write")
	}
	if !menusNeedWriting(ConsoleReport{Unreadable: []string{"/dev/sdb: busy"}}, sp.MenuLine) {
		t.Error("an unreadable menu was taken for fine")
	}
	armed := ConsoleReport{Menus: []MenuView{{Line: menuBase + " zbm.prefer=zroot/ROOT/x!"}}}
	if menusNeedWriting(armed, sp.MenuLine) {
		t.Error("an armed trial needs writing")
	}
}

// A-3052: a wait of -1 is written as zbm.timeout=-1, read back as -1 and not as "no wait set", and kept when
// the menu is hidden and comes back. The controls: a line with no timeout is still told from -1, and 7 is
// written and read as 7.
func TestMenuWaitOfMinusOneIsAWait(t *testing.T) {
	line := SetMenu(menuBase, -1, true)
	if GetArg(line, "zbm.timeout") != "-1" {
		t.Fatalf("a shown menu with -1: %s", line)
	}
	if m := ParseMenu(line); m.Timeout != -1 || m.Skip {
		t.Errorf("-1 reads back as %+v", m)
	}
	hidden := SetMenu(line, -1, false)
	if m := ParseMenu(hidden); !m.Skip || m.Timeout != -1 {
		t.Errorf("a hidden menu keeps its -1 wait: %+v from %s", m, hidden)
	}
	if m := ParseMenu(SetMenu(hidden, -1, true)); m.Skip || m.Timeout != -1 {
		t.Errorf("a menu shown again keeps -1: %+v", m)
	}
	if m := ParseMenu(SetMenu(menuBase, 7, true)); m.Timeout != 7 {
		t.Errorf("control: 7 reads as %d", m.Timeout)
	}
	if ParseMenu("console=tty0").Timeout == -1 {
		t.Error("control: a line with no timeout reads as a wait for a key")
	}
	// The first config row names a wait of -1, and leaves out the default.
	r := ConsoleRow("console=tty0 console=ttyS0,115200n8", &MenuView{Timeout: -1}, "ttyS0")
	if r == nil || r.Fields["boot-menu-timeout"] != -1 {
		t.Errorf("the first config row for -1: %+v", r)
	}
	if r := ConsoleRow("console=tty0 console=ttyS0,115200n8", &MenuView{Timeout: 5}, "ttyS0"); r != nil {
		t.Errorf("control: the default wait is left out: %+v", r)
	}
	spec := ConsoleSpec{Display: true, Primary: "display", BootMenu: true, MenuTimeout: -1}
	if err := spec.Validate(); err != nil {
		t.Errorf("a wait of -1 was refused: %v", err)
	}
	spec.MenuTimeout = -2
	if err := spec.Validate(); err == nil {
		t.Error("a wait of -2 was accepted")
	}
}

// A USB serial port is never on the boot menu's line (2026-11-27, the reference box): the boot menu is its
// own kernel with no USB serial driver, and ZFSBootMenu draws on the LAST console= it is given. With
// primary=serial and ttyUSB0 the menu's line ended in console=ttyUSB0, the menu's start-up failed
// ("/dev/ttyUSB0: No such file or directory") and the box never booted. The OS's line keeps the port.
func TestBootMenuLineNeverHasAUSBSerialPort(t *testing.T) {
	for _, port := range []string{"ttyUSB0", "ttyACM0"} {
		for _, primary := range []string{"serial", "display"} {
			for _, display := range []string{"yes", "no"} {
				if primary == "display" && display == "no" {
					continue // refused: a primary that is off
				}
				sp := spec("serial="+port, "primary="+primary, "display="+display)
				menu := sp.MenuLine(menuBase)
				if strings.Contains(menu, port) || strings.Contains(menu, "ttyUSB") || strings.Contains(menu, "ttyACM") {
					t.Errorf("%s primary=%s display=%s: the boot menu's line has a USB port: %s", port, primary, display, menu)
				}
				if got := ParseConsoles(menu); got.Primary != "display" || !got.Display || got.Serial != "" {
					t.Errorf("%s primary=%s display=%s: the menu is not on the display alone: %+v in %s", port, primary, display, got, menu)
				}
				if os := sp.OSLine(osBase); !strings.Contains(os, "console="+port+",115200n8") {
					t.Errorf("%s primary=%s display=%s: the OS's line lost the port: %s", port, primary, display, os)
				}
			}
		}
	}
	// The positive control: a built-in port is still on the menu, as it always was.
	if menu := spec("serial=ttyS1", "primary=serial").MenuLine(menuBase); !strings.Contains(menu, "console=tty0 console=ttyS1,115200n8") {
		t.Errorf("a built-in port left the menu's line: %s", menu)
	}
	// And the install's own helper says the same.
	if got := strings.Join(MenuConsoleArgs("ttyUSB0,115200n8", true, "serial"), " "); got != "console=tty0" {
		t.Errorf("the install's menu consoles for a USB port are %q, want console=tty0", got)
	}
	if got := strings.Join(MenuConsoleArgs("ttyS0,115200n8", true, "serial"), " "); got != "console=tty0 console=ttyS0,115200n8" {
		t.Errorf("the install's menu consoles for a built-in port are %q", got)
	}
}

// A serial port the box does not have is never on the boot menu's line either (A-3870): a
// number it has no UART for, a mistyped name, a name carried in by a restore from another box. The
// menu draws on the LAST console= and a console with no device stopped its start-up on the reference
// box. Each absent name is left off the line, the OS's line keeps it, and a port the box has stays (the
// positive control, as does a name the box has no more than the others).
func TestBootMenuLineLeavesOutAPortTheBoxDoesNotHave(t *testing.T) {
	for _, port := range []string{"ttyS9", "ttyUSV0", "ttyAMA0", "ttyS4"} {
		portsAbsent[port] = true
		for _, primary := range []string{"serial", "display"} {
			sp := spec("serial="+port, "primary="+primary)
			menu := sp.MenuLine(menuBase)
			if strings.Contains(menu, port) {
				t.Errorf("%s primary=%s: the boot menu's line names a port the box does not have: %s", port, primary, menu)
			}
			if got := ParseConsoles(menu); got.Primary != "display" || !got.Display || got.Serial != "" {
				t.Errorf("%s primary=%s: the menu is not on the display alone: %+v in %s", port, primary, got, menu)
			}
			if os := sp.OSLine(osBase); !strings.Contains(os, "console="+port+",115200n8") {
				t.Errorf("%s primary=%s: the OS's line lost the port: %s", port, primary, os)
			}
		}
		// The installer's own line, with the same default the install makes.
		if got := strings.Join(MenuConsoleArgs(port+",115200n8", true, "serial"), " "); got != "console=tty0" {
			t.Errorf("the install's menu consoles for %s are %q, want console=tty0", port, got)
		}
		delete(portsAbsent, port)
		// Control: the same name, with the port there, is on the menu.
		if menu := spec("serial="+port, "primary=serial").MenuLine(menuBase); !strings.Contains(menu, "console=tty0 console="+port+",115200n8") {
			t.Errorf("control %s: a port the box has left the menu's line: %s", port, menu)
		}
	}
}

// SerialPortPresent reads the kernel's list the way the installer's first port does: a driver and a
// type other than 0. Each of the three ways a port is not there has a port that is.
func TestSerialPortPresentReadsSys(t *testing.T) {
	sys := t.TempDir()
	mk := func(name, typ string, driver bool) {
		d := filepath.Join(sys, "class", "tty", name)
		if driver {
			os.MkdirAll(filepath.Join(d, "device", "driver"), 0o755)
		} else {
			os.MkdirAll(d, 0o755)
		}
		if typ != "" {
			os.WriteFile(filepath.Join(d, "type"), []byte(typ+"\n"), 0o644)
		}
	}
	mk("ttyS0", "4", true)  // there
	mk("ttyS1", "0", true)  // a node with no UART behind it
	mk("ttyS2", "4", false) // no driver
	mk("ttyS3", "", true)   // no type file
	for port, want := range map[string]bool{"ttyS0": true, "ttyS1": false, "ttyS2": false, "ttyS3": false, "ttyS9": false, "tty1": false, "../x0": false} {
		if got := SerialPortPresent(sys, port); got != want {
			t.Errorf("%s: present %v, want %v", port, got, want)
		}
	}
}

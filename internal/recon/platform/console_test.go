package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// fakeConsole is fw-platform's console-set and console-show as the core sees them: a command line
// and a boot menu file per disk, which console-set changes and console-show reports. It is written from
// what the command is documented to do, not from the core's code, so the two can disagree.
type fakeConsole struct {
	rep   showReport
	stuck bool // console-set answers and keeps nothing
	sets  [][]string
	fail  string // console-show's failure, if any
}

func newFakeConsole() *fakeConsole {
	os := showView{Serial: "ttyS0", Speed: "115200", DataBits: "8", Parity: "none", Flow: "none", StopBits: "1", Display: true, Primary: "serial"}
	menu := func(disk, file string) showMenu {
		return showMenu{showView: os, Disk: disk, File: file, Timeout: 5}
	}
	return &fakeConsole{rep: showReport{OS: os, Line: "console=tty0 console=ttyS0,115200n8 loglevel=4", Menus: []showMenu{
		menu("/dev/sda", "EFI/BOOT/BOOTX64.EFI"), menu("/dev/sda", "EFI/ZBM/ZFSBOOTMENU.EFI"),
		menu("/dev/sdb", "EFI/BOOT/BOOTX64.EFI"), menu("/dev/sdb", "EFI/ZBM/ZFSBOOTMENU.EFI"),
	}}}
}

func (f *fakeConsole) exec(args []string) ([]byte, error) {
	if args[0] == "console-show" {
		if f.fail != "" {
			return []byte(f.fail), errors.New("exit status 1")
		}
		b, _ := json.Marshal(f.rep)
		return b, nil
	}
	f.sets = append(f.sets, args)
	kv := map[string]string{}
	for _, a := range args[1:] {
		k, v, _ := strings.Cut(a, "=")
		kv[k] = v
	}
	if len(kv) != 10 {
		return []byte("usage"), errors.New("exit status 1")
	}
	if f.stuck {
		return []byte("Takes effect at the next reboot.\n"), nil
	}
	v := showView{Serial: kv["serial"], Speed: kv["speed"], DataBits: kv["data-bits"], Parity: kv["parity"], Flow: kv["flow-control"], Display: kv["display"] == "yes", Primary: kv["primary"], StopBits: kv["stop-bits"]}
	if kv["serial"] == "none" {
		v = showView{DataBits: "8", Parity: "none", Flow: "none", StopBits: "1", Display: kv["display"] == "yes", Primary: kv["primary"]}
	}
	var words []string
	serial := ""
	if v.Serial != "" {
		p := map[string]string{"none": "n", "even": "e", "odd": "o"}[v.Parity]
		r := ""
		if v.Flow == "hardware" {
			r = "r"
		}
		serial = "console=" + v.Serial + "," + v.Speed + p + v.DataBits + r
	}
	switch {
	case v.Primary == "display" && serial != "":
		words = []string{serial, "console=tty0"}
	case v.Display && serial != "":
		words = []string{"console=tty0", serial}
	case serial != "":
		words = []string{serial}
	default:
		words = []string{"console=tty0"}
	}
	f.rep.OS, f.rep.Line = v, strings.Join(words, " ")+" loglevel=4"
	timeout, _ := strconv.Atoi(kv["timeout"])
	for i := range f.rep.Menus {
		if f.rep.Menus[i].Trial {
			continue
		}
		f.rep.Menus[i].showView = v
		// The boot menu has no USB serial driver and ZFSBootMenu draws on the last console= it is given, so
		// fw-platform leaves a USB port out of the menu's line and the menu is on the display (A-3870).
		if strings.HasPrefix(v.Serial, "ttyUSB") || strings.HasPrefix(v.Serial, "ttyACM") {
			f.rep.Menus[i].showView = showView{DataBits: "8", Parity: "none", Flow: "none", StopBits: v.StopBits, Display: true, Primary: "display"}
		}
		f.rep.Menus[i].Timeout, f.rep.Menus[i].Skip = timeout, kv["boot-menu"] == "no"
	}
	return []byte("Takes effect at the next reboot.\n"), nil
}

// consoleSettings is an effective config with the console's fields as given, as the commit would hold them.
func consoleSettings(t *testing.T, fields map[string]string) *schema.Effective {
	t.Helper()
	reg, err := schema.NewRegistry([]*schema.Object{&system.Console, &system.Resource, &system.Settings})
	if err != nil {
		t.Fatal(err)
	}
	row := schema.NewRow(schema.SingletonID, "")
	for k, v := range fields {
		var in any = v
		if v == "true" || v == "false" {
			in = v == "true"
		} else if k == "boot-menu-timeout" {
			in = json.Number(v)
		}
		val, err := reg.Object(system.ConsolePath).Field(k).Type.Normalize(in)
		if err != nil {
			t.Fatalf("%s=%s: %v", k, v, err)
		}
		row = row.With(k, val)
	}
	b := schema.EmptyConfig().Edit()
	b.Put(system.ConsolePath, row)
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

func consoleBox(t *testing.T) (*Subsystem, *fakeFWPlatform) {
	t.Helper()
	fw := &fakeFWPlatform{next: "on"}
	s := New(Options{FWPlatform: fwPlatform, Exec: fw.exec, Sys: sysTTY(t), Proc: t.TempDir()})
	s.statusTTL = 0
	return s, fw
}

// Each setting reaches console-set in the words it takes, and only a difference from what
// console-show reads is written. The expected arguments are written out here, by hand.
func TestConsoleSettingsReachFWPlatform(t *testing.T) {
	const base = "console-set serial=ttyS0 speed=115200 data-bits=8 parity=none stop-bits=1 flow-control=none display=yes primary=serial boot-menu=yes timeout=5"
	for _, c := range []struct {
		name   string
		fields map[string]string
		want   string // the console-set call, or "" for none
	}{
		{"the defaults write nothing", nil, ""},
		{"speed", map[string]string{"serial-speed": "9600"}, strings.Replace(base, "speed=115200", "speed=9600", 1)},
		{"data bits", map[string]string{"serial-data-bits": "7"}, strings.Replace(base, "data-bits=8", "data-bits=7", 1)},
		{"parity", map[string]string{"serial-parity": "even"}, strings.Replace(base, "parity=none", "parity=even", 1)},
		{"stop bits", map[string]string{"serial-stop-bits": "2"}, strings.Replace(base, "stop-bits=1", "stop-bits=2", 1)},
		{"flow control", map[string]string{"serial-flow-control": "hardware"}, strings.Replace(base, "flow-control=none", "flow-control=hardware", 1)},
		{"a port", map[string]string{"serial-port": "ttyUSB0"}, strings.Replace(base, "serial=ttyS0", "serial=ttyUSB0", 1)},
		{"serial off: the display is the primary, though primary says serial", map[string]string{"serial": "false"},
			"console-set serial=none speed=115200 data-bits=8 parity=none stop-bits=1 flow-control=none display=yes primary=display boot-menu=yes timeout=5"},
		{"display off", map[string]string{"display": "false"}, strings.Replace(base, "display=yes", "display=no", 1)},
		{"primary display", map[string]string{"primary": "display"}, strings.Replace(base, "primary=serial", "primary=display", 1)},
		{"the menu off", map[string]string{"boot-menu": "false"}, strings.Replace(base, "boot-menu=yes", "boot-menu=no", 1)},
		{"the menu's wait", map[string]string{"boot-menu-timeout": "30"}, strings.Replace(base, "timeout=5", "timeout=30", 1)},
		{"a wait of 0", map[string]string{"boot-menu-timeout": "0"}, strings.Replace(base, "timeout=5", "timeout=0", 1)},
		{"a wait for a key for ever", map[string]string{"boot-menu-timeout": "-1"}, strings.Replace(base, "timeout=5", "timeout=-1", 1)},
	} {
		s, fw := consoleBox(t)
		e := consoleSettings(t, c.fields)
		if _, err := pass(t, s, e); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		got := ""
		if n := len(fw.console.sets); n > 1 {
			t.Errorf("%s: %d console-set calls", c.name, n)
		} else if n == 1 {
			got = fwPlatform + " " + strings.Join(fw.console.sets[0], " ")
		}
		want := ""
		if c.want != "" {
			want = fwPlatform + " " + c.want
		}
		if got != want {
			t.Errorf("%s: ran\n %q\nwant\n %q", c.name, got, want)
		}
		// Read back, as a second pass and as verify do: nothing to write, no drift.
		fw.calls = nil
		d, _ := s.Desired(e)
		a, err := s.Actual(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if ops := s.Plan(d, a); len(ops) != 0 {
			t.Errorf("%s: a second pass plans %v", c.name, ops)
		}
		if drift := s.Verify(context.Background(), d); len(drift) != 0 {
			t.Errorf("%s: drift after apply: %v", c.name, drift)
		}
		for _, call := range fw.calls {
			if strings.Contains(call, "console-set") {
				t.Errorf("%s: a read-back wrote: %s", c.name, call)
			}
		}
	}
}

// A change to another setting doesn't touch the consoles: it is the don't-disturb rule, with its control
// (a console change does reach console-set, above).
func TestConsoleUntouchedByOtherChanges(t *testing.T) {
	s, fw := consoleBox(t)
	if _, err := pass(t, s, consoleSettings(t, map[string]string{"sysrq": "no", "idle-timeout": "5m"})); err != nil {
		t.Fatal(err)
	}
	if len(fw.console.sets) != 0 {
		t.Errorf("console-set ran for sysrq: %v", fw.console.sets)
	}
}

// A set that doesn't take is drift, as a property that didn't take would be, and the status says what is
// really there.
func TestConsoleSetThatDidNotTakeIsDrift(t *testing.T) {
	s, fw := consoleBox(t)
	fw.console = newFakeConsole()
	fw.console.stuck = true
	e := consoleSettings(t, map[string]string{"serial-speed": "9600"})
	if _, err := pass(t, s, e); err != nil {
		t.Fatal(err)
	}
	d, _ := s.Desired(e)
	drift := s.Verify(context.Background(), d)
	if len(drift) != 1 || drift[0].Object != "console-boot" || !strings.Contains(drift[0].Want, "9600") {
		t.Fatalf("drift %v", drift)
	}
	st, err := s.Status(context.Background(), e.Rows(system.ConsolePath)[0])
	if err != nil {
		t.Fatal(err)
	}
	if st["next-boot-consoles"] != "console=tty0 console=ttyS0,115200n8" {
		t.Errorf("the status says %v, not what is there", st["next-boot-consoles"])
	}
}

// Boot menus that disagree, one disk's menu left behind, are drift and are put right by the next
// console-set; an armed trial's menu is not compared; the control is every menu agreeing.
func TestConsoleMenusThatDisagree(t *testing.T) {
	s, fw := consoleBox(t)
	fw.console = newFakeConsole()
	fw.console.rep.Menus[3].Timeout = 9
	e := consoleSettings(t, nil)
	ops, err := pass(t, s, e)
	if err != nil || len(ops) != 1 {
		t.Fatalf("a menu that was left behind: ops %v, err %v", ops, err)
	}
	if fw.console.rep.Menus[3].Timeout != 5 {
		t.Error("console-set didn't put it right")
	}
	// An armed trial: its menu has its own timers and is left, so it is not a disagreement.
	fw.console.rep.Menus = append(fw.console.rep.Menus, showMenu{showView: fw.console.rep.OS, Disk: "/dev/sda", File: "EFI/ZBM/TRIAL.EFI", Timeout: 1, Trial: true})
	if ops, err := pass(t, s, e); err != nil || len(ops) != 0 {
		t.Errorf("an armed trial: ops %v, err %v", ops, err)
	}
	// A boot partition that can't be read is not a guess.
	fw.console.rep.Unreadable = []string{"/dev/sdb: the boot partition can't be mounted: busy"}
	d, _ := s.Desired(e)
	if drift := s.Verify(context.Background(), d); len(drift) != 1 || !strings.Contains(drift[0].Got, "can't be mounted") {
		t.Errorf("an unreadable boot partition: %v", drift)
	}
}

// With no boot menu file on any disk, the command line is still checked, and the missing menu is said in
// the status and not made into a write that can never succeed.
func TestConsoleWithNoBootMenuFile(t *testing.T) {
	s, fw := consoleBox(t)
	fw.console = newFakeConsole()
	fw.console.rep.Menus = nil
	e := consoleSettings(t, nil)
	if ops, err := pass(t, s, e); err != nil || len(ops) != 0 {
		t.Errorf("defaults, no menu: ops %v, err %v", ops, err)
	}
	e = consoleSettings(t, map[string]string{"serial-speed": "9600"})
	if ops, err := pass(t, s, e); err != nil || len(ops) != 1 {
		t.Errorf("a speed, no menu: ops %v, err %v", ops, err)
	}
	st, _ := s.Status(context.Background(), e.Rows(system.ConsolePath)[0])
	if !strings.Contains(fmt.Sprint(st["boot-state"]), "no boot menu file") {
		t.Errorf("the status doesn't say: %v", st["boot-state"])
	}
}

// With no fw-platform, a console setting other than the default is refused, E-CONSOLE-3, naming the
// setting, and the defaults aren't. Controls: each of those settings is taken with fw-platform.
func TestConsoleRefusedWithoutFWPlatform(t *testing.T) {
	ran := 0
	none := New(Options{Exec: func(context.Context, string, ...string) ([]byte, error) { ran++; return nil, nil }, Sys: sysTTY(t)})
	ctx := context.Background()
	for _, c := range []struct{ field, value string }{
		{"serial-speed", "9600"}, {"serial-data-bits", "7"}, {"serial-parity", "odd"}, {"serial-stop-bits", "2"},
		{"serial-flow-control", "hardware"}, {"serial-port", "ttyS1"}, {"serial", "false"}, {"display", "false"},
		{"primary", "display"}, {"boot-menu", "false"}, {"boot-menu-timeout", "10"},
	} {
		e := consoleSettings(t, map[string]string{c.field: c.value})
		d, _ := none.Desired(e)
		ops := none.Plan(d, State{})
		var p *schema.Problem
		if err := none.Check(ctx, ops); !errors.As(err, &p) || p.Code != "E-CONSOLE-3" || p.Field != c.field {
			t.Errorf("%s=%s with no fw-platform: %v", c.field, c.value, err)
		}
		s, _ := consoleBox(t)
		if ops, err := pass(t, s, e); err != nil || len(ops) != 1 {
			t.Errorf("control: %s=%s with fw-platform: %v %v", c.field, c.value, ops, err)
		}
	}
	if ops, err := pass(t, none, consoleSettings(t, nil)); err != nil || len(ops) != 0 {
		t.Errorf("the defaults with no fw-platform: %v %v", ops, err)
	}
	if ran != 0 {
		t.Errorf("a program ran %d times with no fw-platform", ran)
	}
}

// An empty serial-port is the first port the kernel has, or ttyS0 with none: the same reading the
// installer's first config makes, so an install that kept its first port isn't rewritten.
func TestConsoleEmptyPortIsTheFirstFound(t *testing.T) {
	sys := t.TempDir()
	add := func(name, typ string, driver bool) {
		d := filepath.Join(sys, "class", "tty", name)
		_ = os.MkdirAll(filepath.Join(d, "device"), 0o755)
		_ = os.WriteFile(filepath.Join(d, "type"), []byte(typ+"\n"), 0o644)
		if driver {
			// A directory stands in for the symlink the kernel has: the code only asks that it is there.
			_ = os.MkdirAll(filepath.Join(d, "device", "driver"), 0o755)
		}
	}
	add("tty1", "0", true)    // the display: not a port
	add("ttyS0", "0", true)   // reserved by the driver, no port there
	add("ttyS1", "4", false)  // no driver
	add("ttyS2", "4", true)   // the first one that is there
	add("ttyUSB0", "0", true) // later
	s := New(Options{Sys: sys, Cmdline: noCmdline(t)})
	d, _ := s.Desired(consoleSettings(t, nil))
	if d.(State).Boot.OS.Serial != "ttyS2" {
		t.Errorf("the first port found is %s", d.(State).Boot.OS.Serial)
	}
	d, _ = New(Options{Sys: sysTTY(t), Cmdline: noCmdline(t)}).Desired(consoleSettings(t, nil))
	if d.(State).Boot.OS.Serial != "ttyS0" {
		t.Errorf("with none found: %s", d.(State).Boot.OS.Serial)
	}
	d, _ = s.Desired(consoleSettings(t, map[string]string{"serial-port": "ttyUSB0"}))
	if d.(State).Boot.OS.Serial != "ttyUSB0" {
		t.Errorf("a port that was named: %s", d.(State).Boot.OS.Serial)
	}
	d, _ = s.Desired(consoleSettings(t, map[string]string{"serial-port": "ttyACM0"}))
	if d.(State).Boot.OS.Serial != "ttyACM0" {
		t.Errorf("a CDC ACM port that was named: %s", d.(State).Boot.OS.Serial)
	}
}

// The status says what the boot partitions hold, whether a reboot is waiting, and what couldn't be read.
func TestConsoleStatusNextBoot(t *testing.T) {
	ctx := context.Background()
	s, fw := consoleBox(t)
	e := consoleSettings(t, map[string]string{"serial-speed": "9600", "serial-parity": "even", "serial-data-bits": "7", "serial-stop-bits": "2", "boot-menu-timeout": "9"})
	row := e.Rows(system.ConsolePath)[0]
	proc := s.o.Proc
	cmdline := func(line string) { _ = os.WriteFile(filepath.Join(proc, "cmdline"), []byte(line+"\n"), 0o644) }

	cmdline("console=tty0 console=ttyS0,115200n8 loglevel=4")
	st, err := s.Status(ctx, row)
	if err != nil {
		t.Fatal(err)
	}
	if st["reboot-pending"] != "no" || st["next-boot-consoles"] != "console=tty0 console=ttyS0,115200n8" || st["next-boot-stop-bits"] != "1" {
		t.Errorf("before the change: %v", st)
	}
	if _, err := pass(t, s, e); err != nil {
		t.Fatal(err)
	}
	st, _ = s.Status(ctx, row)
	if st["reboot-pending"] != "yes" || st["next-boot-consoles"] != "console=tty0 console=ttyS0,9600e7" || st["next-boot-stop-bits"] != "2" {
		t.Errorf("after the change, before the reboot: %v", st)
	}
	menus := st["next-boot-menu"].([]string)
	if len(menus) != 4 || menus[0] != "/dev/sda EFI/BOOT/BOOTX64.EFI: shown, waits 9 s, console=tty0 console=ttyS0,9600e7" {
		t.Errorf("the menus: %q", menus)
	}
	// The reboot happens: the command line the kernel started with is what was written, including the stop bits.
	cmdline("console=tty0 console=ttyS0,9600e7 loglevel=4 flintwall.stopbits=2")
	if st, _ = s.Status(ctx, row); st["reboot-pending"] != "no" {
		t.Errorf("after the reboot: %v", st["reboot-pending"])
	}
	// Only the stop bits differ: a reboot is waiting.
	cmdline("console=tty0 console=ttyS0,9600e7 loglevel=4")
	if st, _ = s.Status(ctx, row); st["reboot-pending"] != "yes" {
		t.Errorf("stop bits alone: %v", st["reboot-pending"])
	}
	// What can't be read is said, and a disk that is gone is said.
	fw.console.rep.Gone = []string{"/dev/sdc"}
	fw.console.rep.Unreadable = []string{"/dev/sdb: the boot partition can't be mounted: busy"}
	st, _ = s.Status(ctx, row)
	if bs := fmt.Sprint(st["boot-state"]); !strings.Contains(bs, "/dev/sdc isn't on this machine") || !strings.Contains(bs, "can't be mounted") {
		t.Errorf("boot-state: %q", bs)
	}
	// console-show failing is said, not a failed status.
	fw.console.fail = "no command line"
	st, err = s.Status(ctx, row)
	if err != nil || !strings.Contains(fmt.Sprint(st["boot-state"]), "no command line") || st["next-boot-consoles"] != "" {
		t.Errorf("console-show failed: %v %v", st, err)
	}
	// No fw-platform: nothing is made up.
	st, _ = New(Options{Proc: proc, Sys: sysTTY(t)}).Status(ctx, row)
	if st["next-boot-consoles"] != "" || st["reboot-pending"] != "" || st["boot-state"] != "" {
		t.Errorf("no fw-platform: %v", st)
	}
}

// The status polls, and each poll would mount every boot partition: the cache answers within its time,
// and an apply forgets it. Actual never uses it.
func TestConsoleStatusIsCachedAndApplyForgets(t *testing.T) {
	s, fw := consoleBox(t)
	s.statusTTL = 1 << 40
	e := consoleSettings(t, nil)
	row := e.Rows(system.ConsolePath)[0]
	count := func() (n int) {
		for _, c := range fw.calls {
			if strings.HasSuffix(c, "console-show") {
				n++
			}
		}
		return
	}
	s.Status(context.Background(), row)
	s.Status(context.Background(), row)
	if count() != 1 {
		t.Errorf("two polls read %d times", count())
	}
	if _, err := s.Actual(context.Background()); err != nil {
		t.Fatal(err)
	}
	if count() != 2 {
		t.Errorf("Actual used the cache: %d reads", count())
	}
	e2 := consoleSettings(t, map[string]string{"serial-speed": "9600"})
	if _, err := pass(t, s, e2); err != nil {
		t.Fatal(err)
	}
	before := count()
	s.Status(context.Background(), row)
	if count() != before+1 {
		t.Error("an apply didn't forget the cached reading")
	}
}

// A console-show that gives no answer (it reads the pools, so a failing zpool is one way) must not end the
// pass: Actual would then fail the whole reconcile before any subsystem's alarms are updated, the pool
// tool's own "unreadable" alarm among them. It is drift, and nothing is written for it. Control: with the
// answer back and the menus as the config wants them there is no drift; with them not as wanted, console-set
// is planned, so the unread case is not just "never plans".
func TestConsoleShowFailingIsDriftNotAFailedRead(t *testing.T) {
	ctx := context.Background()
	s, fw := consoleBox(t)
	fw.console = newFakeConsole()
	e := consoleSettings(t, map[string]string{"boot-menu-timeout": "30"})
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	fw.console.fail = "fw-platform: zpool: exit status 1"
	a, err := s.Actual(ctx)
	if err != nil {
		t.Fatalf("Actual failed the pass: %v", err)
	}
	if ops := s.Plan(d, a); len(ops) != 0 {
		t.Errorf("planned %v on a console-show that gave no answer", ops)
	}
	var got []string
	for _, dr := range s.Verify(ctx, d) {
		got = append(got, dr.Object+" "+dr.Field+": "+dr.Got)
	}
	if len(got) != 1 || !strings.Contains(got[0], "console-boot read") || !strings.Contains(got[0], "zpool") {
		t.Errorf("drift %q, want one that names the unreadable boot state", got)
	}
	fw.console.fail = ""
	a, err = s.Actual(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if ops := s.Plan(d, a); len(ops) != 1 || ops[0].Object != "console-boot" {
		t.Errorf("with the answer back, the wait of 30 is not planned: %v", ops)
	}
}

// A console-show that hangs is cut at its limit and is drift, not a pass that never ends: the pool tool
// hanging (as a suspended pool makes it) must still let the alarms be updated, its own among them.
func TestConsoleShowHangingIsCutAtItsLimit(t *testing.T) {
	old := consoleShowLimit
	consoleShowLimit = 100 * time.Millisecond
	defer func() { consoleShowLimit = old }()
	s := New(Options{FWPlatform: fwPlatform, Sys: sysTTY(t), Proc: t.TempDir(), Exec: func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if len(args) > 0 && args[0] == "console-show" {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return []byte("on\n"), nil
	}})
	// The outer limit only keeps a broken limit from hanging the test: the read must be over well before it.
	outer, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	t0 := time.Now()
	a, err := s.Actual(outer)
	if err != nil {
		t.Fatalf("Actual failed the pass: %v", err)
	}
	if took := time.Since(t0); took > 2*time.Second {
		t.Errorf("took %s", took)
	}
	if !strings.Contains(a.(State).Boot.Unread, "deadline") {
		t.Errorf("unread: %q", a.(State).Boot.Unread)
	}
}

// A-3052: the boot menu's wait takes -1, a key for ever, and nothing below it. The control is 0, which the
// same type takes.
func TestBootMenuWaitTakesMinusOneAndNothingLower(t *testing.T) {
	reg, err := schema.NewRegistry([]*schema.Object{&system.Console, &system.Resource, &system.Settings})
	if err != nil {
		t.Fatal(err)
	}
	typ := reg.Object(system.ConsolePath).Field("boot-menu-timeout").Type
	for _, ok := range []string{"-1", "0", "600"} {
		if _, err := typ.Normalize(json.Number(ok)); err != nil {
			t.Errorf("%s was refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"-2", "601"} {
		if _, err := typ.Normalize(json.Number(bad)); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	if got := describeBoot(bootState{OS: consoleView{Display: true, Primary: "display"}, Timeout: -1}); !strings.Contains(got, "for a key for ever") {
		t.Errorf("a wait of -1 is described as %q", got)
	}
	if got := describeBoot(bootState{OS: consoleView{Display: true, Primary: "display"}, Timeout: 7}); !strings.Contains(got, "waits 7 s") {
		t.Errorf("control: a wait of 7 is described as %q", got)
	}
}

// A device with a CDC-ACM interface plugged in later sorts before ttyS0 and must not become the default
// console. Controls: with no built-in port the USB one is the default, and a named port is kept.
func TestConsoleDefaultPortIgnoresAUSBDeviceWhileABuiltInPortIsThere(t *testing.T) {
	add := func(sys, name, typ string) {
		d := filepath.Join(sys, "class", "tty", name)
		_ = os.MkdirAll(filepath.Join(d, "device", "driver"), 0o755)
		if typ != "" {
			_ = os.WriteFile(filepath.Join(d, "type"), []byte(typ+"\n"), 0o644)
		}
	}
	sys := t.TempDir()
	add(sys, "ttyS0", "4")
	port := func(sys string) string {
		d, _ := New(Options{Sys: sys, Cmdline: noCmdline(t)}).Desired(consoleSettings(t, nil))
		return d.(State).Boot.OS.Serial
	}
	if got := port(sys); got != "ttyS0" {
		t.Fatalf("before the device: %s", got)
	}
	add(sys, "ttyACM0", "") // a CDC-ACM port has a driver and no type file
	add(sys, "ttyUSB0", "")
	if got := port(sys); got != "ttyS0" {
		t.Errorf("a CDC-ACM and a USB port plugged in move the default to %s", got)
	}
	usbOnly := t.TempDir()
	add(usbOnly, "ttyUSB0", "")
	add(usbOnly, "ttyACM0", "")
	if got := port(usbOnly); got != "ttyACM0" {
		t.Errorf("control: with no built-in port the default is %s", got)
	}
}

// A-3299: the reboot-pending status reads the same command line as the alarm does, the file
// Options.Cmdline names when it is set. The proc directory holds a line that says "no" and the named
// file a line that says "yes"; with the option unset the proc one decides (the control).
func TestRebootPendingReadsTheCmdlineOption(t *testing.T) {
	ctx := context.Background()
	s, _ := consoleBox(t)
	e := consoleSettings(t, nil)
	row := e.Rows(system.ConsolePath)[0]
	_ = os.WriteFile(filepath.Join(s.o.Proc, "cmdline"), []byte("console=tty0 console=ttyS0,115200n8\n"), 0o644)
	other := filepath.Join(t.TempDir(), "cmdline")
	_ = os.WriteFile(other, []byte("console=tty0 console=ttyS0,9600e7\n"), 0o644)
	if st, err := s.Status(ctx, row); err != nil || st["reboot-pending"] != "no" {
		t.Fatalf("control: the proc line is the one the next boot has: %v %v", st["reboot-pending"], err)
	}
	s.o.Cmdline = other
	if st, err := s.Status(ctx, row); err != nil || st["reboot-pending"] != "yes" {
		t.Errorf("the option's file is not the one read: %v %v", st["reboot-pending"], err)
	}
}

// sysTTY is a /sys with the one built-in serial port the console tests name, ttyS0, there: a driver and a
// type other than 0, as the kernel lists a port that has hardware (A-3870 keeps the boot menu's line to ports there).
func sysTTY(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	return d + ttyAt(t, d, "ttyS0", "4")
}

// ttyAt makes a port under /sys/class/tty with the given type, and returns "" (for chaining onto the root).
func ttyAt(t *testing.T, sys, name, typ string) string {
	t.Helper()
	tty := filepath.Join(sys, "class", "tty", name)
	if err := os.MkdirAll(filepath.Join(tty, "device", "driver"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tty, "type"), []byte(typ+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return ""
}

// A serial-port the box does not have is warned at commit (W-CONSOLE-6) and kept off the boot menu's
// line (A-3870). Controls: a port that is there, an empty port (the default is found on the box),
// serial off, and a port with type 0 (a node with no UART).
func TestAPortTheBoxDoesNotHaveIsWarnedAndKeptOffTheMenu(t *testing.T) {
	sys := sysTTY(t)
	ttyAt(t, sys, "ttyS1", "0")
	s := New(Options{Sys: sys, Cmdline: noCmdline(t)})
	cases := []struct {
		name   string
		fields map[string]string
		warn   bool
	}{
		{"a port with no UART number", map[string]string{"serial-port": "ttyS9"}, true},
		{"a mistyped name", map[string]string{"serial-port": "ttyUSV0"}, true},
		{"a node of type 0", map[string]string{"serial-port": "ttyS1"}, true},
		{"a USB adapter not plugged in", map[string]string{"serial-port": "ttyUSB0"}, true},
		{"the port the box has", map[string]string{"serial-port": "ttyS0"}, false},
		{"the default port", map[string]string{"display": "true"}, false},
		{"serial off", map[string]string{"serial-port": "ttyS9", "serial": "false"}, false},
	}
	for _, c := range cases {
		cfg := consoleSettings(t, c.fields).Config
		ws := s.ConsoleWarnings(cfg)
		if c.warn != (len(ws) == 1) || (c.warn && (ws[0].Code != "W-CONSOLE-6" || ws[0].Severity != schema.SevWarning)) {
			t.Errorf("%s: %+v", c.name, ws)
		}
		if len(ws) > 0 && strings.Contains(ws[0].Message, "A-3870") {
			t.Errorf("%s: an id in the message: %s", c.name, ws[0].Message)
		}
		if got := s.CommitWarnings(cfg); c.warn != (len(got) == 1) {
			t.Errorf("%s: CommitWarnings %+v", c.name, got)
		}
		// What the next boot's menu is given: the display alone for a port that is not there, and the
		// OS's own line keeps the port.
		d := s.desiredBoot(consoleSettings(t, c.fields).Rows(system.ConsolePath)[0])
		if c.warn && c.fields["serial-port"] != "ttyUSB0" && (d.Menu.Serial != "" || !d.Menu.Display) {
			t.Errorf("%s: the menu's wanted consoles name the port: %+v", c.name, d.Menu)
		}
		if c.warn && d.OS.Serial != c.fields["serial-port"] {
			t.Errorf("%s: the OS's wanted line lost the port: %+v", c.name, d.OS)
		}
		if !c.warn && c.fields["serial"] != "false" && d.Menu.Serial == "" {
			t.Errorf("%s control: a port that is there is off the menu: %+v", c.name, d.Menu)
		}
	}
}

// An empty serial-port keeps the serial console the running command line names, so a USB device plugged in
// later does not move the login on a box with no built-in port (A-4052). Controls: a line with
// no serial console follows the first port found as at install, a named serial-port wins, and a box that
// was installed on the USB port keeps it.
func TestConsoleDefaultPortKeepsWhatTheCommandLineHas(t *testing.T) {
	sys := t.TempDir()
	ttyAt(t, sys, "ttyS0", "0") // a node with no UART: the box has no built-in port
	dir := t.TempDir()
	line := func(l string) string {
		p := filepath.Join(dir, "cmdline")
		os.WriteFile(p, []byte(l+"\n"), 0o644)
		return p
	}
	port := func(cmdline string, fields map[string]string) string {
		d, _ := New(Options{Sys: sys, Cmdline: cmdline}).Desired(consoleSettings(t, fields))
		return d.(State).Boot.OS.Serial
	}
	installed := line("root=ZFS=x console=tty0 console=ttyS0,115200n8 loglevel=4")
	if got := port(installed, nil); got != "ttyS0" {
		t.Fatalf("before the device: %s", got)
	}
	ttyAt(t, sys, "ttyACM0", "") // a CDC-ACM device is plugged in
	if got := port(installed, nil); got != "ttyS0" {
		t.Errorf("a device plugged in moves the default to %s", got)
	}
	if got := port(installed, map[string]string{"serial-port": "ttyACM0"}); got != "ttyACM0" {
		t.Errorf("control: a named port wins: %s", got)
	}
	if got := port(line("root=ZFS=x console=tty0 loglevel=4"), nil); got != "ttyACM0" {
		t.Errorf("control: a line with no serial console follows the first port found: %s", got)
	}
	if got := port(filepath.Join(dir, "missing"), nil); got != "ttyACM0" {
		t.Errorf("control: no line to read follows the first port found: %s", got)
	}
	if got := port(line("console=tty0 console=ttyACM0,115200n8"), nil); got != "ttyACM0" {
		t.Errorf("control: an install on the USB port keeps it: %s", got)
	}
}

// noCmdline names a kernel command line that does not exist, so a test of the port the box would choose
// is not decided by the console= of the machine running the test: a hosted CI runner's names ttyS0.
func noCmdline(t *testing.T) string { return filepath.Join(t.TempDir(), "cmdline") }

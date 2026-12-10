package platform

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/statuscheck"
	"flintwall.org/flintwall/internal/schema/system"
)

func fakeProc(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"sys/kernel/sysrq": "16\n", "sys/kernel/printk": "7\t4\t1\t7\n", "sys/kernel/ctrl-alt-del": "1\n",
		"sys/kernel/osrelease": "6.18.60-0-lts\n", "uptime": "3725.31 7000.00\n", "loadavg": "0.15 0.10 0.05 1/100 1234\n",
		"stat":     "cpu  1 2 3\ncpu0 1 2 3\ncpu1 1 2 3\nintr 0\n",
		"meminfo":  "MemTotal:        4045444 kB\nMemFree:          100000 kB\nMemAvailable:    3600000 kB\n",
		"consoles": "ttyS0                -W- (EC p a)    4:64\n",
	}
	for name, text := range files {
		p := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(text), 0o644)
	}
	return dir
}

func effective(t *testing.T, fields map[string]any) *schema.Effective {
	t.Helper()
	reg, err := schema.NewRegistry([]*schema.Object{&system.Console, &system.Resource})
	if err != nil {
		t.Fatal(err)
	}
	b := schema.EmptyConfig().Edit()
	r := schema.NewRow(schema.SingletonID, "")
	for k, v := range fields {
		val, err := reg.Object(system.ConsolePath).Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		r = r.With(k, val)
	}
	b.Put(system.ConsolePath, r)
	return &schema.Effective{Registry: reg, Config: b.Done()}
}

// The console's keys and messages reach the kernel as platform.md says, read back from the files
// themselves: sysrq safe is 176, kernel-messages err, the default (A-845), is a console level of 4, and the kernel hands
// Ctrl-Alt-Del to init, whose wrapper reads the file. With no file to write, nothing is touched.
func TestConsoleKeysAndMessages(t *testing.T) {
	proc := fakeProc(t)
	file := filepath.Join(t.TempDir(), "console.env")
	s := New(Options{ConsoleFile: file, Proc: proc})
	ctx := context.Background()
	for _, c := range []struct {
		fields               map[string]any
		sysrq, printk, words string
	}{
		{nil, "176", "4\t4\t1\t7", "CTRL_ALT_DEL=reboot\nSERIAL_TERM=vt100\nSERIAL_COLOR=no\n"},
		{map[string]any{"sysrq": "no", "kernel-messages": "warn", "ctrl-alt-del": "ignore", "serial-terminal": "xterm", "serial-color": true}, "0", "5\t4\t1\t7", "CTRL_ALT_DEL=ignore\nSERIAL_TERM=xterm\nSERIAL_COLOR=yes\n"},
		{map[string]any{"sysrq": "all", "kernel-messages": "info"}, "1", "7\t4\t1\t7", "CTRL_ALT_DEL=reboot\nSERIAL_TERM=vt100\nSERIAL_COLOR=no\n"},
	} {
		d, err := s.Desired(effective(t, c.fields))
		if err != nil {
			t.Fatal(err)
		}
		a, _ := s.Actual(ctx)
		if err := s.Apply(ctx, s.Plan(d, a)); err != nil {
			t.Fatal(err)
		}
		read := func(n string) string {
			b, _ := os.ReadFile(filepath.Join(proc, "sys", "kernel", n))
			return strings.TrimSpace(string(b))
		}
		got, _ := os.ReadFile(file)
		if read("sysrq") != c.sysrq || strings.ReplaceAll(read("printk"), " ", "\t") != c.printk || read("ctrl-alt-del") != "0" || string(got) != c.words {
			t.Errorf("%v: sysrq %q printk %q ctrl-alt-del %q file %q", c.fields, read("sysrq"), read("printk"), read("ctrl-alt-del"), got)
		}
		if drift := s.Verify(ctx, d); len(drift) != 0 {
			t.Errorf("%v: drift after apply: %v", c.fields, drift)
		}
		a, _ = s.Actual(ctx)
		if ops := s.Plan(d, a); len(ops) != 0 {
			t.Errorf("%v: a second pass plans %v", c.fields, ops)
		}
	}
	// No file: the tests' daemons share a kernel with the machine, and leave it alone.
	quiet := New(Options{Proc: proc})
	d, _ := quiet.Desired(effective(t, map[string]any{"sysrq": "all"}))
	a, _ := quiet.Actual(ctx)
	if ops := quiet.Plan(d, a); len(ops) != 0 {
		t.Errorf("with no console file: %v", ops)
	}
}

// /system/resource reads /proc: the values here are worked out by hand from the fake files.
func TestResourceStatus(t *testing.T) {
	s := New(Options{Proc: fakeProc(t), Sys: t.TempDir(), Version: "0.6.0"})
	st := s.resource(context.Background())
	want := map[string]any{"uptime": int64(3725), "kernel": "6.18.60-0-lts", "cpu-count": 2, "cpu-load": "0.15 0.10 0.05",
		"memory-total": int64(4045444 << 10), "memory-free": int64(3600000 << 10), "version": "0.6.0"}
	for k, v := range want {
		if st[k] != v {
			t.Errorf("%s: %v, want %v", k, st[k], v)
		}
	}
	// The product path: what the producer returned fits what /system/resource declares.
	if seen := statuscheck.Check(t, &system.Resource, st); len(seen) < 8 {
		t.Errorf("only %v were checked", seen)
	}
	if c := s.console()["active-kernel-consoles"].([]string); len(c) != 1 || !strings.HasPrefix(c[0], "ttyS0 -W-") {
		t.Errorf("consoles: %v", c)
	}
}

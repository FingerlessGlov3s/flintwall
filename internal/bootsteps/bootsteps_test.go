package bootsteps

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

func TestConsolesFromTheCommandLine(t *testing.T) {
	for _, c := range []struct{ cmdline, want string }{
		{"root=ZFS=zroot/ROOT/fw-1 console=tty0 console=ttyS0,115200n8 loglevel=4", "tty1 ttyS0:serial"},
		{"console=ttyS1,38400 console=tty1", "ttyS1:serial tty1"},
		{"console=ttyUSB0", "ttyUSB0:serial"},
		{"console=ttyACM0,115200n8", "ttyACM0:serial"},
		{"console=tty0 console=tty1 console=../etc/x quiet", "tty1"},
		{"quiet", ""},
	} {
		var got []string
		for _, k := range Consoles(c.cmdline) {
			s := k.Dev
			if k.Serial {
				s += ":serial"
			}
			got = append(got, s)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%q: %v, want %q", c.cmdline, got, c.want)
		}
	}
}

func TestSerialOrScreen(t *testing.T) {
	for dev, serial := range map[string]bool{"/dev/tty1": false, "tty12": false, "/dev/ttyS0": true, "ttyUSB0": true, "ttyACM0": true, "/dev/hvc0": true, "ttyAMA0": true, "/dev/pts/0": true, "tty": true} {
		if IsSerialTTY(dev) != serial {
			t.Errorf("%s: serial %v", dev, !serial)
		}
	}
}

// A step's line is one line: an error's newlines and control characters don't reach the console.
func TestLineIsOneLine(t *testing.T) {
	l := Line("Firewall loaded", Failed, "nft:\n\033[2Jcleared\tscreen", false)
	if l != "[ failed] Firewall loaded: nft: [2Jcleared screen\r\n" {
		t.Errorf("%q", l)
	}
	if l := Line("Interfaces up", Waiting, "", true); l != "\033[1;33m[waiting]\033[0m Interfaces up\r\n" {
		t.Errorf("%q", l)
	}
	if l := Line("x", OK, strings.Repeat("a", 500), false); len(l) > 230 {
		t.Errorf("not cut: %d", len(l))
	}
}

func TestSerialColorFromTheConsoleFile(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "console.env")
	if SerialColor(f) {
		t.Error("no file is colour")
	}
	os.WriteFile(f, []byte("CTRL_ALT_DEL=reboot\nSERIAL_TERM=vt100\nSERIAL_COLOR=no\n"), 0o644)
	if SerialColor(f) {
		t.Error("no is colour")
	}
	os.WriteFile(f, []byte("CTRL_ALT_DEL=reboot\nSERIAL_COLOR=yes\n"), 0o644)
	if !SerialColor(f) {
		t.Error("yes isn't colour")
	}
}

func pendingPrinter(t *testing.T, state string) (*Printer, *bytes.Buffer, *bytes.Buffer) {
	screen, serial := &bytes.Buffer{}, &bytes.Buffer{}
	bufs := map[string]*bytes.Buffer{"tty1": screen, "ttyS0": serial}
	return &Printer{Consoles: Consoles("console=tty0 console=ttyS0,115200n8"), StateFile: state,
		Open: func(dev string) (io.WriteCloser, error) { return nopCloser{bufs[dev]}, nil }}, screen, serial
}

// What the core never showed is failed with the core gone, red on the screen and plain on serial,
// with core-state's notes under it; waiting while it runs; and nothing once the core has shown its own.
func TestPendingSteps(t *testing.T) {
	state := filepath.Join(t.TempDir(), "boot-steps")
	os.WriteFile(state, []byte("firewall ok\ninterfaces failed\n"), 0o644)
	p, screen, serial := pendingPrinter(t, state)
	if n := Pending(p, false, []string{"The core isn't running, so no config can be applied or changed.", ""}); n != 3 {
		t.Errorf("%d shown, want 3", n)
	}
	want := "[ failed] Forwarding on: the core isn't running\r\n[ failed] Services started\r\n[ failed] Addons started\r\n          The core isn't running, so no config can be applied or changed.\r\n"
	if serial.String() != want {
		t.Errorf("serial:\n%q\nwant\n%q", serial.String(), want)
	}
	if !strings.Contains(screen.String(), "\033[1;31m[ failed]\033[0m Forwarding on") {
		t.Errorf("screen: %q", screen.String())
	}
	if strings.Contains(serial.String(), "Firewall") || strings.Contains(serial.String(), "Interfaces") {
		t.Error("showed a step the core had shown")
	}

	p, _, serial = pendingPrinter(t, state)
	Pending(p, true, nil)
	if !strings.HasPrefix(serial.String(), "[waiting] Forwarding on: the core hasn't got here yet\r\n") {
		t.Errorf("running: %q", serial.String())
	}

	os.WriteFile(state, []byte("firewall ok\nend\n"), 0o644)
	p, screen, serial = pendingPrinter(t, state)
	if n := Pending(p, false, []string{"x"}); n != 0 || serial.Len()+screen.Len() != 0 {
		t.Errorf("after end: %d, %q", n, serial.String())
	}

	// No file at all, as when the core never started: every step.
	p, _, serial = pendingPrinter(t, filepath.Join(t.TempDir(), "none"))
	if n := Pending(p, false, nil); n != 5 || !strings.HasPrefix(serial.String(), "[ failed] Firewall loaded: the core isn't running") {
		t.Errorf("%d %q", n, serial.String())
	}
}

func TestStepOf(t *testing.T) {
	for sub, want := range map[string]Step{"firewall": Firewall, "conntrack-helpers": Firewall, "links": Interfaces, "routes": Interfaces,
		"forwarding": Forwarding, "sshd": Services, "dns": Services, "containers": Services, "addon": Addons} {
		if got := StepOf(sub); got != want {
			t.Errorf("%s: %s, want %s", sub, got, want)
		}
	}
}

//go:build linux

package nettest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestConsoleMissingAlarm: a console the kernel's command line names that the machine has no device for is an
// error alarm (A-3263). The control is the harness's own command line, which names none: no console-missing alarm.
// Nothing here is on the network, so IPv4 and IPv6 don't come into it.
func TestConsoleMissingAlarm(t *testing.T) {
	has := func(b *Box) string {
		for _, k := range b.alarms() {
			if strings.HasPrefix(k, "console-missing:") {
				return k
			}
		}
		return ""
	}
	control := newBox(t, "cm1")
	control.Start()
	time.Sleep(3 * time.Second)
	if k := has(control); k != "" {
		t.Fatalf("control: a command line naming no serial console raised %s", k)
	}

	b := newBox(t, "cm2")
	line := filepath.Join(b.dir, "cmdline-missing")
	if err := os.WriteFile(line, []byte("root=test console=tty0 console=ttyUSB9,115200n8\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b.Args = append(b.Args, "--cmdline-file", line)
	b.Start()
	eventually(t, 20*time.Second, "the console-missing alarm for ttyUSB9", func() bool { return has(b) == "console-missing:ttyUSB9" })
}

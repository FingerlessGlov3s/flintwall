//go:build linux

package nettest

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/iphone"
	"flintwall.org/flintwall/internal/testenv"
)

// The core's own code starts, asks and stops the real pairing daemon. No
// phone is needed: the daemon sees none, so the tool answers "no device", and what is checked is the
// code that runs them (OSHost.Prepare, StartMux, Pair, StopMux), and what it leaves on the box: the
// directory above the daemon's own is kept at mode 700 though the daemon opens its own up, the run
// directory is root's, the phone's device node is the account's while the daemon runs and root's again
// after, and nothing runs after the release. The control is the daemon's own directory, which really
// is opened up (the reason for the level above).
func TestIPhoneOSHostRunsTheRealDaemon(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	for _, p := range []string{iphone.Usbmuxd, iphone.Idevpair} {
		if _, err := os.Stat(p); err != nil {
			t.Skipf("%s is not installed on this VM: apk add usbmuxd libimobiledevice-progs", p)
		}
	}
	if err := exec.Command("id", iphone.Account).Run(); err != nil {
		t.Skip("no " + iphone.Account + " account on this VM")
	}
	if _, err := os.Stat("/sys/bus/usb"); err != nil {
		testenv.Hardware(t, "a USB controller, which usbmuxd needs to start; this machine has none")
	}
	// A device node the phone would have, made as a plain file, as the code only changes its owner and mode.
	const bus, dev = 99, 99
	node := fmt.Sprintf("/dev/bus/usb/%03d/%03d", bus, dev)
	if err := os.MkdirAll("/dev/bus/usb/099", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(node, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll("/dev/bus/usb/099")
	// The image's link to the records, as the build makes it (a VM that was used before may have another).
	os.RemoveAll("/var/lib/lockdown")
	if err := os.MkdirAll("/var/lib/flintwall", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(iphone.RecordsDir, "/var/lib/lockdown"); err != nil {
		t.Fatal(err)
	}
	defer os.Remove("/var/lib/lockdown")
	h := iphone.OSHost{}
	defer h.StopMux(context.Background())

	mode := func(p string) string {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%o", st.Mode().Perm())
	}
	owner := func(p string) uint32 {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Sys().(*syscall.Stat_t).Uid
	}

	m := iphone.New(h)
	m.Settle = 200 * time.Millisecond
	ph := iphone.Phone{Port: "9-9", Serial: "TESTSERIAL", Bus: bus, Dev: dev}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	r := m.Check(ctx, ph)
	if r.State != iphone.NoDevice {
		t.Errorf("with no phone the check says %q (%s), want no-device", r.State, r.Message)
	}
	if !m.Running() {
		t.Fatal("the daemon is not running after a check (the pass did not start it)")
	}
	if got := mode(iphone.StateDir); got != "700" {
		t.Errorf("the directory above the daemon's own is mode %s after the daemon started, want 700", got)
	}
	if got := mode(iphone.RecordsDir); got != "775" {
		t.Errorf("control: the daemon's own directory is mode %s, which the daemon is known to set to 775: the level above has nothing to shield", got)
	}
	if owner(iphone.RunDir) != 0 || mode(iphone.RunDir) != "755" {
		t.Errorf("the run directory is owner %d mode %s, want root's 755", owner(iphone.RunDir), mode(iphone.RunDir))
	}
	if owner(node) == 0 || mode(node) != "660" {
		t.Errorf("while it runs the phone's node is owner %d mode %s, want the account's 660", owner(node), mode(node))
	}
	// The same through the watcher: no phone waits for a carrier, so the service is stopped.
	m.Step(ctx, nil)
	if m.Running() {
		t.Error("the daemon is still running after a look with no phone waiting")
	}
	if owner(node) != 0 || mode(node) != "600" {
		t.Errorf("after the release the node is owner %d mode %s, want root's 600 back", owner(node), mode(node))
	}
	if out, err := exec.Command("pidof", "usbmuxd").Output(); err == nil {
		t.Errorf("a usbmuxd still runs: %s", out)
	}
}

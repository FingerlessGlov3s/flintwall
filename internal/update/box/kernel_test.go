package box

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The addresses are written in the kernel's own form by hand, read from its source
// (net/ipv4/tcp_ipv4.c and net/ipv6/tcp_ipv6.c print each 32-bit word in host order).
func TestParseListening(t *testing.T) {
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0A0200C0:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1 1 0 100 0 0 10 0\n" +
		"   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0\n" +
		"   2: 0A0200C0:0016 0B0200C0:C350 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 0\n"
	tcp6 := "  sl  local_address                         remote_address                        st\n" +
		"   0: B80D0120000000000000000010000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000\n" +
		"   1: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000\n" +
		"   2: 0000000000000000FFFF00000A0200C0:0050 00000000000000000000000000000000:0000 0A 00000000:00000000\n"
	got := map[string]bool{}
	for _, ap := range ParseListening(tcp) {
		got[ap.String()] = true
	}
	for _, ap := range ParseListening(tcp6) {
		got[ap.String()] = true
	}
	for _, want := range []string{"192.0.2.10:22", "127.0.0.1:8080", "[2001:db8::10]:22", "[::]:443", "192.0.2.10:80"} {
		if !got[want] {
			t.Errorf("%s missing from %v", want, got)
		}
	}
	if len(got) != 5 {
		t.Errorf("an established socket counted, or something else: %v", got)
	}
	d := t.TempDir()
	_ = os.WriteFile(filepath.Join(d, "tcp"), []byte(tcp), 0o644)
	_ = os.WriteFile(filepath.Join(d, "tcp6"), []byte(tcp6), 0o644)
	l := Paths{ProcNet: d}.Listening()
	if l["127.0.0.1:8080"] || !l["[2001:db8::10]:22"] || !l["[::]:443"] {
		t.Errorf("loopback counts, or the rest don't: %v", l)
	}
}

func TestWatchdogResetAndUnclean(t *testing.T) {
	d := t.TempDir()
	p := Paths{SysWDT: d, BootRun: filepath.Join(d, "boot-running")}
	if p.WatchdogReset("iTCO_wdt") != "unknown" || p.Unclean() != 0 {
		t.Error("with nothing there")
	}
	w := filepath.Join(d, "watchdog0")
	_ = os.MkdirAll(w, 0o755)
	_ = os.WriteFile(filepath.Join(w, "bootstatus"), []byte("0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(w, "options"), []byte("0x8120\n"), 0o644)
	if got := p.WatchdogReset("iTCO_wdt"); got != "no" {
		t.Errorf("a timer that can say, and didn't reset: %s", got)
	}
	_ = os.WriteFile(filepath.Join(w, "bootstatus"), []byte("32\n"), 0o644)
	if got := p.WatchdogReset("iTCO_wdt"); got != "yes" {
		t.Errorf("WDIOF_CARDRESET: %s", got)
	}
	// A timer that can't say why it reset is unknown, not no.
	_ = os.WriteFile(filepath.Join(w, "bootstatus"), []byte("0\n"), 0o644)
	_ = os.WriteFile(filepath.Join(w, "options"), []byte("0x8100\n"), 0o644)
	if got := p.WatchdogReset("iTCO_wdt"); got != "unknown" {
		t.Errorf("a timer with no cause flag: %s, want unknown", got)
	}
	_ = os.WriteFile(p.BootRun, []byte("2 1700000000\n"), 0o644)
	if p.Unclean() != 2 {
		t.Error("unclean")
	}
}

// A board with two timers: the one that was armed (or recorded) is the one asked, and the other's
// boot status is not read in its place (A-2725). watchdog0 is iTCO_wdt, which can say and says it did
// not reset; watchdog1 is it87_wdt, which has no device link and can't say. A reset by it87_wdt must read
// unknown, where the old read of every timer said no because iTCO_wdt could say.
func TestWatchdogResetAsksOnlyTheNamedTimer(t *testing.T) {
	d := t.TempDir()
	sys := filepath.Join(d, "class", "watchdog")
	w0, w1 := filepath.Join(sys, "watchdog0"), filepath.Join(sys, "watchdog1")
	drv := filepath.Join(d, "devices", "wdt0", "driver")
	for _, p := range []string{w0, w1, drv} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(d, "module", "iTCO_wdt"), filepath.Join(drv, "module")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	if err := os.Symlink(filepath.Join(d, "devices", "wdt0"), filepath.Join(w0, "device")); err != nil {
		t.Skipf("no symlinks here: %v", err)
	}
	put := func(dir, name, v string) { _ = os.WriteFile(filepath.Join(dir, name), []byte(v), 0o644) }
	put(w0, "bootstatus", "0x0\n")
	put(w0, "options", "0x8120\n")
	put(w1, "bootstatus", "0x0\n") // it87_wdt: no cause flag in its options
	put(w1, "options", "0x8100\n")
	p := Paths{SysWDT: sys}
	if got := p.WatchdogReset("it87_wdt"); got != "unknown" {
		t.Errorf("the timer that can't say, with another that can: %s, want unknown", got)
	}
	if got := p.WatchdogReset("iTCO_wdt"); got != "no" {
		t.Errorf("control, the timer that can say and didn't reset: %s, want no", got)
	}
	// The other's reset does not count for the named one, and its own does.
	put(w0, "bootstatus", "0x20\n")
	if got := p.WatchdogReset("it87_wdt"); got != "unknown" {
		t.Errorf("the other timer reset: it87_wdt reads %s, want unknown", got)
	}
	if got := p.WatchdogReset("iTCO_wdt"); got != "yes" {
		t.Errorf("control: iTCO_wdt's own reset: %s", got)
	}
	if got := p.WatchdogReset(""); got != "unknown" {
		t.Errorf("no driver named: %s", got)
	}
}

// With two timers and no way to tell which one the driver made, neither is read: a reset flag on the
// other timer is not this one's (A-2725). Control: with one timer left it is read.
func TestWatchdogResetAmbiguousTimersAreUnknown(t *testing.T) {
	d := t.TempDir()
	put := func(timer, v string) {
		w := filepath.Join(d, timer)
		_ = os.MkdirAll(w, 0o755)
		_ = os.WriteFile(filepath.Join(w, "bootstatus"), []byte(v), 0o644)
		_ = os.WriteFile(filepath.Join(w, "options"), []byte("0x8120\n"), 0o644)
	}
	put("watchdog0", "0x20\n")
	put("watchdog1", "0x0\n")
	p := Paths{SysWDT: d}
	for _, drv := range []string{"it87_wdt", "iTCO_wdt"} {
		if got := p.WatchdogReset(drv); got != "unknown" {
			t.Errorf("%s among two timers it can't tell apart: %s, want unknown", drv, got)
		}
	}
	if err := os.RemoveAll(filepath.Join(d, "watchdog1")); err != nil {
		t.Fatal(err)
	}
	if got := p.WatchdogReset("it87_wdt"); got != "yes" {
		t.Errorf("control, one timer left: %s, want yes", got)
	}
}

// Stale ESP mounts are unmounted only under the ESP lock, taken without waiting.
func TestStaleESPMountsAreLeftWhileTheLockIsHeld(t *testing.T) {
	esp, other := SplitESPMounts([]string{"/run/flintwall/esp-sda1", "/run/flintwall/be", "/run/flintwall/esp-sdb1"}, "/run/flintwall")
	if len(esp) != 2 || len(other) != 1 || other[0] != "/run/flintwall/be" {
		t.Fatalf("split: %v %v", esp, other)
	}
	var umounted []string
	umount := func(m string) error { umounted = append(umounted, m); return nil }
	unlocked := 0
	free := func() (func(), error) { return func() { unlocked++ }, nil }
	held := func() (func(), error) { return nil, errors.New("held") }
	// Held by a reader: nothing is unmounted, and that is no error.
	if err := releaseESPMounts(esp, held, umount); err != nil || len(umounted) != 0 {
		t.Fatalf("held: %v %v", err, umounted)
	}
	// Control: with the lock free both go, and the lock is let go.
	if err := releaseESPMounts(esp, free, umount); err != nil || len(umounted) != 2 || unlocked != 1 {
		t.Fatalf("free: %v %v %d", err, umounted, unlocked)
	}
	// No ESP mounts: the lock is not even asked for.
	if err := releaseESPMounts(nil, func() (func(), error) { t.Error("lock asked for"); return nil, errors.New("x") }, umount); err != nil {
		t.Fatal(err)
	}
}

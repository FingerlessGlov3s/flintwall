package disk

import (
	"strings"

	"context"
	"flintwall.org/flintwall/internal/schema"
	"os"
	"strconv"
	"testing"
	"time"
)

// A disk action that has started is not killed because the client that asked has gone. Each action
// that runs fw-platform sees a context the caller's cancel does not reach, and one with its own deadline. The
// control: the caller's own context is cancelled, so a leak would show.
func TestDiskActionsRunUnderAContextTheCallerCannotCancel(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(p *PoolSub, ctx context.Context) error
	}{
		{"wipe", func(p *PoolSub, ctx context.Context) error {
			_, err := p.wipe(ctx, map[string]any{"partition": "/dev/sdz9", "force": true})
			return err
		}},
		{"attach", func(p *PoolSub, ctx context.Context) error {
			_, err := p.fwPlatform(ctx, "attach", map[string]any{"existing": "/dev/sda", "new": "/dev/sdc"})
			return err
		}},
		{"sync-esp", func(p *PoolSub, ctx context.Context) error { _, err := p.syncESP(ctx); return err }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
			p, _ := newPool(t, z)
			p.o.FWPlatform = "/x/fw-platform"
			var seenErr error
			var hasDeadline, ran bool
			base := p.d.o.Exec
			p.d.o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
				if name == "/x/fw-platform" {
					ran, seenErr = true, ctx.Err()
					_, hasDeadline = ctx.Deadline()
					return []byte("ok"), nil
				}
				return base(ctx, name, args...)
			}
			ctx, cancel := context.WithCancel(context.Background())
			cancel() // the client went away before the program started
			if err := tc.run(p, ctx); err != nil {
				t.Fatal(err)
			}
			if !ran {
				t.Fatal("fw-platform was not run")
			}
			if seenErr != nil {
				t.Errorf("fw-platform ran under a cancelled context: %v", seenErr)
			}
			if !hasDeadline {
				t.Error("no deadline: a stuck program would hold the pool for ever")
			}
			if ctx.Err() == nil {
				t.Error("control: the caller's context is not cancelled")
			}
		})
	}
}

// A member's serial in the layout is the serial of the drive the member is on, not of one whose
// name is a prefix of it: /dev/sda is a prefix of /dev/sdaa2. The map of readings is walked in no fixed
// order, so the wrong answer came and went; the loop makes it show. The control: the member on /dev/sda2
// is still given its own serial.
func TestLayoutSerialIsOfTheDriveNotAPrefixOfItsName(t *testing.T) {
	js := poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)
	js = strings.ReplaceAll(js, "sdb2", "sdaa2")
	for i := 0; i < 40; i++ {
		z := &zfake{status: js, props: map[string]string{}}
		p, _ := newPool(t, z)
		p.d.readings["A"] = Reading{Serial: "SER-A", Device: "/dev/sda"}
		p.d.readings["AA"] = Reading{Serial: "SER-AA", Device: "/dev/sdaa"}
		st, err := p.Status(context.Background(), schema.EffRow{})
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range layoutLines(st) {
			switch {
			case strings.HasPrefix(l, "sdaa2 ") && !strings.Contains(l, "serial SER-AA"):
				t.Fatalf("the member on /dev/sdaa2 got another drive's serial: %s", l)
			case strings.HasPrefix(l, "sda2 ") && !strings.Contains(l, "serial SER-A"):
				t.Fatalf("control: the member on /dev/sda2 lost its serial: %s", l)
			}
		}
	}
}

// A drive that stopped answering with nothing wrong at its last reading is still remembered after
// the core restarts, so its serial names the dead member (A-2748); it raises no alarm, as before. The
// control: forget removes it for good, a restart does not bring it back.
func TestHealthyLostDriveIsKeptAcrossARestartAndRaisesNothing(t *testing.T) {
	dir := t.TempDir()
	d := New(Options{Dir: dir, Zpool: "zpool", Now: func() time.Time { return time.Unix(1772000000, 0) }})
	r := Reading{Serial: "SER-GONE", Device: "/dev/sdb", Model: "M", SMART: true, Wear: -1}
	d.settings = Settings{Wear: 90, Temp: 60, Disks: map[string]Override{}}
	d.mu.Lock()
	d.readings[r.Serial] = r
	d.lastRead = time.Unix(1772000000, 0)
	d.mu.Unlock()
	if al := d.diskAlerts(r.Serial, r, d.settings); len(al) != 0 {
		t.Fatalf("the fixture is not healthy: %v", al)
	}
	d.mu.Lock()
	d.lost[r.Serial] = lostDisk{r: r, since: d.lastRead}
	d.saveLost()
	d.mu.Unlock()

	d2 := New(Options{Dir: dir, Zpool: "zpool", Now: time.Now})
	l, ok := d2.lost[r.Serial]
	if !ok || l.r.Device != "/dev/sdb" {
		t.Fatalf("a restart forgot a drive that left healthy: %+v", d2.lost)
	}
	for _, a := range d2.Alerts(context.Background(), nil) {
		if strings.HasPrefix(a.Kind, "disk-missing") {
			t.Errorf("a healthy lost drive raised %s", a.Kind)
		}
	}
	if _, err := d2.forget(r.Serial); err != nil {
		t.Fatal(err)
	}
	if d3 := New(Options{Dir: dir, Zpool: "zpool", Now: time.Now}); len(d3.lost) != 0 {
		t.Errorf("control: a forgotten drive came back after a restart: %v", d3.lost)
	}
}

// A scheduled scrub waits for a long self-test on a SATA drive. Such a drive's reading says only
// "self-test routine in progress, 90% left", with neither "long" nor "extended". Two ways to know it is long:
// the core started it, or what is left is more than a whole short test takes. The controls: a short test
// with a little left, and no test at all, let the scrub run.
func TestScrubWaitsForALongSATATest(t *testing.T) {
	sat := func(left int) Reading {
		data, err := os.ReadFile("testdata/qemu-sat.json")
		if err != nil {
			t.Fatal(err)
		}
		s := strings.Replace(string(data), `"string": "completed without error",
        "passed": true
      },
      "polling_minutes"`, `"string": "self-test routine in progress",
        "remaining_percent": `+strconv.Itoa(left)+`
      },
      "polling_minutes"`, 1)
		if s == string(data) {
			t.Fatal("the fixture did not change")
		}
		r, err := Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	long, short := sat(90), sat(2) // 54 minutes extended: 90% is 48 minutes; 2% is about one minute
	if !long.TestLong {
		t.Errorf("48 minutes left of a test that takes at most 54 is not a short test: %+v", long.TestInProgress)
	}
	if short.TestLong {
		t.Errorf("a minute left is within a short test (2 minutes): %q", short.TestInProgress)
	}
	for _, tc := range []struct {
		name string
		r    Reading
		want bool
	}{
		{"long by what is left", long, true},
		{"short, almost done", short, false},
		{"none", Reading{Serial: "S"}, false},
	} {
		z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
		p, _ := newPool(t, z)
		tc.r.Serial = "S1"
		p.d.readings["S1"] = tc.r
		if got := p.longTestRunning(); got != tc.want {
			t.Errorf("%s: longTestRunning=%v want %v", tc.name, got, tc.want)
		}
	}
	// The core started a long test on a drive whose reading says only that a test is on.
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p, _ := newPool(t, z)
	p.d.readings["S1"] = Reading{Serial: "S1", TestInProgress: "in progress, 99% left"}
	if p.longTestRunning() {
		t.Error("control: a test of unknown kind that the core did not start counted as long")
	}
	// The core starts a long test on it, through the action that does.
	p.d.o.Smartctl = "/x/smartctl"
	if _, err := p.d.test(context.Background(), Reading{Serial: "S1", Device: "/dev/sdz", Type: "sat"}, "long"); err != nil {
		t.Fatal(err)
	}
	if !p.longTestRunning() {
		t.Error("a long test the core started was not waited for")
	}
	// And a short one is not one to wait for: it replaces the note.
	if _, err := p.d.test(context.Background(), Reading{Serial: "S1", Device: "/dev/sdz", Type: "sat"}, "short"); err != nil {
		t.Fatal(err)
	}
	if p.longTestRunning() {
		t.Error("control: a short test the core started was waited for as a long one")
	}
}

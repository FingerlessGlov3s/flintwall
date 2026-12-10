package disk

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

const espOK = `[{"disk":"/dev/sda","in-step":true,"entry":true},{"disk":"/dev/sdb","in-step":true,"entry":true}]`
const espBad = `[{"disk":"/dev/sda","in-step":true,"entry":true},{"disk":"/dev/sdb","in-step":false,"entry":false,"detail":"2 files differ from the running boot partition"}]`

// espPool is a pool whose fw-platform answers with out, and counts its calls.
func espPool(t *testing.T, out *string, fail *bool, calls *[]string) (*PoolSub, *time.Time) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`), list: "zroot\t1000\t100\n", used: ""}
	p, now := newPool(t, z)
	p.o.FWPlatform = "fw-platform"
	p.d.o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "fw-platform" && len(args) > 0 && args[0] == "retire-pending" {
			return nil, nil // nothing pending; its own test is in pool_test.go
		}
		if name == "fw-platform" {
			*calls = append(*calls, strings.Join(args, " "))
			if *fail {
				return []byte("sgdisk: not found\n"), errors.New("exit status 1")
			}
			return []byte(*out), nil
		}
		return z.exec(ctx, name, args...)
	}
	return p, now
}

// A boot partition out of step, or a disk without a boot entry, is the disk-esp alarm for that disk; a
// healthy pair raises none. A reading that fails keeps the alarms (Hold) instead of clearing them.
func TestESPAlarm(t *testing.T) {
	out, fail := espOK, false
	var calls []string
	p, _ := espPool(t, &out, &fail, &calls)
	ctx := context.Background()
	set := PoolSettings{Scrub: "first-sat 03:00", SpaceWarn: 80}
	if k := kind(p.Alerts(ctx, set)); k["disk-esp:/dev/sda"] != "" || k["disk-esp:/dev/sdb"] != "" {
		t.Fatalf("the control, a healthy pair: %v", k)
	}
	out = espBad
	p.mu.Lock()
	p.espRead = false
	p.mu.Unlock()
	a := p.Alerts(ctx, set)
	k := kind(a)
	if k["disk-esp:/dev/sdb"] != "warning" || k["disk-esp:/dev/sda"] != "" {
		t.Fatalf("a bad second disk: %v", k)
	}
	for _, x := range a {
		if x.Kind == "disk-esp:/dev/sdb" && (!strings.Contains(x.Detail, "not in step") || !strings.Contains(x.Detail, "no boot entry")) {
			t.Errorf("detail %q", x.Detail)
		}
	}
	// An unreadable boot partition holds the alarms, and says so.
	fail = true
	p.mu.Lock()
	p.espRead = false
	p.mu.Unlock()
	a = p.Alerts(ctx, set)
	held := false
	for _, x := range a {
		if x.Kind == "disk-pool-status-unreadable" {
			for _, h := range x.Hold {
				held = held || h == "disk-esp:"
			}
		}
	}
	if !held {
		t.Errorf("a failed reading doesn't hold disk-esp: %+v", a)
	}
}

// The reading is kept for ten minutes, so the alarm pass does not mount the partitions each time.
func TestESPReadingIsKept(t *testing.T) {
	out, fail := espOK, false
	var calls []string
	p, now := espPool(t, &out, &fail, &calls)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := p.esp(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	if len(calls) != 1 {
		t.Errorf("3 looks, %d readings", len(calls))
	}
	*now = now.Add(11 * time.Minute)
	p.esp(ctx, false)
	if len(calls) != 2 {
		t.Errorf("after 11 minutes: %d readings", len(calls))
	}
}

func TestSyncESPRunsFWPlatformAndRefusesWhileBusy(t *testing.T) {
	out, fail := espOK, false
	var calls []string
	p, _ := espPool(t, &out, &fail, &calls)
	ctx := context.Background()
	if _, err := p.Action(ctx, "", "sync-esp", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 1 || calls[0] != "sync-esp" {
		t.Errorf("calls %v", calls)
	}
	fail = true
	if _, err := p.Action(ctx, "", "sync-esp", nil, "", nil); err == nil || !strings.Contains(err.Error(), "sgdisk") {
		t.Errorf("a failure should carry what fw-platform said: %v", err)
	}
	// busy: another action holds the pool
	fail = false
	if err := p.begin("scrub"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Action(ctx, "", "sync-esp", nil, "", nil); err == nil {
		t.Error("sync-esp ran while another action did")
	}
	p.end()
}

func TestESPLines(t *testing.T) {
	st, err := ParseESP([]byte(espBad))
	if err != nil {
		t.Fatal(err)
	}
	l := ESPLines(st)
	if len(l) != 2 || !strings.Contains(l[0], "in step with the running one, boot entry present") || !strings.Contains(l[1], "NOT in step") || !strings.Contains(l[1], "MISSING") {
		t.Errorf("%q", l)
	}
	if _, err := ParseESP([]byte("not json")); err == nil {
		t.Error("garbage parsed")
	}
}

// A quota below what the dataset already uses is refused before anything is set (W-DISK-2); a quota
// above it is not (the control).
func TestQuotaBelowUseIsRefusedBeforeApply(t *testing.T) {
	z := &zfake{used: "900000\n"}
	p, _ := newPool(t, z)
	ctx := context.Background()
	below := recon.Op{Data: poolOp{Quota: map[string]int64{"zroot/data/log": 500000}}}
	above := recon.Op{Data: poolOp{Quota: map[string]int64{"zroot/data/log": 2000000}}}
	if err := p.Check(ctx, []recon.Op{above}); err != nil {
		t.Errorf("a quota above the use: %v", err)
	}
	err := p.Check(ctx, []recon.Op{below})
	if err == nil || !strings.Contains(err.Error(), "W-DISK-2") || !strings.Contains(err.Error(), "zroot/data/log") {
		t.Errorf("a quota below the use: %v", err)
	}
	if z.ran("zfs", "set") != 0 {
		t.Error("Check set something")
	}
}

// An arc-max that is a number is left in the file the next boot reads, and auto removes it. The
// controls: auto with no file plans nothing, and the same number again plans nothing.
func TestArcMaxIsLeftForTheNextBoot(t *testing.T) {
	z := &zfake{props: map[string]string{"size": "100000000000", "autotrim": "off", "autoexpand": "on", "failmode": "continue"}}
	p, _ := newPool(t, z)
	ctx := context.Background()
	set := PoolSettings{Scrub: "first-sat 03:00", SpaceWarn: 80, MetricsQuota: 512 << 20, Autotrim: "no", Failmode: "continue", Autoexpand: true}
	plan := func(s PoolSettings) []recon.Op { return p.Plan(s, s) }
	// the sysfs value in the test pool is 1 GiB; ask for exactly that, so only the file differs
	set.ArcMax = 1 << 30
	ops := plan(set)
	if len(ops) != 1 || !strings.Contains(ops[0].Detail, "arc-max for the next boot") {
		t.Fatalf("a number with no file: %+v", ops)
	}
	if err := p.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p.o.ArcBoot)
	if err != nil || strings.TrimSpace(string(b)) != "1073741824" {
		t.Fatalf("the file: %q %v", b, err)
	}
	for _, o := range plan(set) {
		if strings.Contains(o.Detail, "next boot") {
			t.Errorf("the same number again plans the file: %+v", o)
		}
	}
	// auto removes it
	set.ArcMax = 0
	p.mu.Lock()
	p.applied = false
	p.mu.Unlock()
	ops = plan(set)
	found := false
	for _, o := range ops {
		found = found || strings.Contains(o.Detail, "next boot")
	}
	if !found {
		t.Fatalf("auto with a file: %+v", ops)
	}
	if err := p.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.o.ArcBoot); err == nil {
		t.Error("auto left the file")
	}
}

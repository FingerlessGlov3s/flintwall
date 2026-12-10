package disk

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/platform"
)

// trimJSON is zpool status -j --json-int -t for a pool of two disks, each in the given trim state. state is
// zpool's own word (ACTIVE, COMPLETE, SUSPENDED, CANCELED, NONE); notsup marks both as unable to trim.
func trimJSON(state string, notsup int) string {
	leaf := func(n string) string {
		return fmt.Sprintf(`"%s":{"name":"%s","vdev_type":"disk","path":"/dev/%s","state":"ONLINE","read_errors":0,"write_errors":0,"checksum_errors":0,"slow_ios":0,"trim_state":"%s","trimmed":1000,"to_trim":2000,"trim_time":1772003600,"trim_errors":0,"trim_notsup":%d}`, n, n, n, state, notsup)
	}
	return fmt.Sprintf(`{"output_version":{"command":"zpool status","vers_major":0,"vers_minor":1},"pools":{"zroot":{"name":"zroot","state":"ONLINE",
"error_count":0,"vdevs":{"zroot":{"name":"zroot","vdev_type":"root","state":"ONLINE","read_errors":0,"write_errors":0,"checksum_errors":0,"vdevs":{
"mirror-0":{"name":"mirror-0","vdev_type":"mirror","state":"ONLINE","read_errors":0,"write_errors":0,"checksum_errors":0,"vdevs":{%s,%s}}}}}}}}`, leaf("sda2"), leaf("sdb2"))
}

// trimPool is a pool with the trim schedule given, applied, and the first look taken just before the slot.
func trimPool(t *testing.T, status string, sched string) (*PoolSub, *zfake, *time.Time) {
	t.Setenv("TZ", "UTC")
	z := &zfake{status: status}
	p, now := newPool(t, z)
	p.set, p.applied = PoolSettings{Scrub: "none", Trim: sched}, true
	*now = time.Date(2026, 3, 8, 3, 55, 0, 0, time.UTC) // a Sunday
	p.Tick(context.Background())                       // the first look only notes the time
	*now = time.Date(2026, 3, 8, 4, 1, 0, 0, time.UTC)
	return p, z, now
}

func trimAlerts(t *testing.T, p *PoolSub, z *zfake) string {
	var ks []string
	for _, a := range p.Alerts(context.Background(), p.set) {
		ks = append(ks, a.Kind+" "+a.Detail)
	}
	return strings.Join(ks, "\n")
}

func TestTrimScheduleStartsOnceAtItsSlot(t *testing.T) {
	ctx := context.Background()
	p, z, now := trimPool(t, trimJSON("COMPLETE", 0), "sun 04:00")
	// Before the slot nothing runs (the control for "it ran because it was due").
	*now = time.Date(2026, 3, 8, 3, 59, 0, 0, time.UTC)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 0 {
		t.Fatalf("a trim before its slot: %d", n)
	}
	*now = time.Date(2026, 3, 8, 4, 1, 0, 0, time.UTC)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Fatalf("the slot's trim: %d runs, %v", n, z.calls)
	}
	// The same slot is not used twice, and the next one is a week on.
	*now = now.Add(time.Minute)
	p.Tick(ctx)
	*now = now.Add(3 * 24 * time.Hour)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Errorf("a second trim in the same week: %d", n)
	}
	*now = time.Date(2026, 3, 15, 4, 1, 0, 0, time.UTC)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 2 {
		t.Errorf("the next week's slot: %d", n)
	}
	if k := trimAlerts(t, p, z); strings.Contains(k, "disk-trim-failed") {
		t.Errorf("an alarm for a trim that ran: %s", k)
	}
}

func TestTrimScheduleNoneNeverTrimsAndDoesNotCatchUp(t *testing.T) {
	ctx := context.Background()
	// On, so the scheduler has taken a first look; then off for a month.
	p, z, now := trimPool(t, trimJSON("COMPLETE", 0), "daily 04:00")
	p.mu.Lock()
	p.set.Trim = "none"
	p.mu.Unlock()
	p.Tick(ctx)
	*now = now.Add(30 * 24 * time.Hour)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 0 {
		t.Fatalf("none trimmed: %d", n)
	}
	// Switched on a month later: the first look only notes the time, so no old slot is made up.
	p.mu.Lock()
	p.set.Trim = "daily 04:00"
	p.mu.Unlock()
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 0 {
		t.Fatalf("a slot from while it was off was made up: %d", n)
	}
	*now = now.Add(24 * time.Hour)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Errorf("control: the first slot after switching on: %d", n)
	}
}

func TestTrimAlreadyRunningIsLeftAlone(t *testing.T) {
	ctx := context.Background()
	for _, state := range []string{"ACTIVE"} {
		p, z, _ := trimPool(t, trimJSON(state, 0), "sun 04:00")
		p.Tick(ctx)
		if n := z.ran("zpool", "trim"); n != 0 {
			t.Errorf("%s: started over a trim that runs: %d", state, n)
		}
		if k := trimAlerts(t, p, z); strings.Contains(k, "disk-trim-failed") {
			t.Errorf("%s: a running trim is not a failure: %s", state, k)
		}
	}
	// A suspended trim (the trim action's stop) is not running: the slot resumes it, where it used to be
	// skipped at every slot for good.
	p, z, _ := trimPool(t, trimJSON("SUSPENDED", 0), "sun 04:00")
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Errorf("a suspended trim was not resumed at its slot: %d", n)
	}
	// Control: a finished one does not stop the next.
	p, z, _ = trimPool(t, trimJSON("COMPLETE", 0), "sun 04:00")
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Errorf("control: %d", n)
	}
}

func TestTrimOnAPoolThatCannotTrimIsSaidAndRetriedAtTheNextSlot(t *testing.T) {
	ctx := context.Background()
	p, z, now := trimPool(t, trimJSON("NONE", 1), "sun 04:00")
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 0 {
		t.Fatalf("zpool trim run on a pool of disks that cannot: %d", n)
	}
	k := trimAlerts(t, p, z)
	if !strings.Contains(k, "disk-trim-failed:zroot") || !strings.Contains(k, "no disk of the pool supports trim") {
		t.Fatalf("no alarm saying why: %q", k)
	}
	// The status says it too.
	st, err := p.Status(ctx, schema.EffRow{})
	if err != nil {
		t.Fatal(err)
	}
	if lt := fmt.Sprint(st["last-trim"]); !strings.HasPrefix(lt, "failed 2026-03-08T04:01:00Z: no disk of the pool supports trim") {
		t.Errorf("last-trim: %q", lt)
	}
	if nt := fmt.Sprint(st["next-trim"]); nt != "2026-03-15T04:00:00Z" {
		t.Errorf("next-trim: %q", nt)
	}
	// A pool whose disks can trim, at the next slot, runs and ends the alarm.
	z.mu.Lock()
	z.status = trimJSON("COMPLETE", 0)
	z.mu.Unlock()
	*now = time.Date(2026, 3, 15, 4, 1, 0, 0, time.UTC)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Fatalf("the next slot: %d", n)
	}
	if k := trimAlerts(t, p, z); strings.Contains(k, "disk-trim-failed") {
		t.Errorf("the alarm outlived the trim that worked: %s", k)
	}
}

func TestTrimThatZpoolRefusesRaisesTheAlarmWithItsWords(t *testing.T) {
	ctx := context.Background()
	p, z, now := trimPool(t, trimJSON("COMPLETE", 0), "daily 04:00")
	z.failTrim = "cannot trim 'zroot': the pool is resilvering"
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Fatalf("trim attempts: %d", n)
	}
	if k := trimAlerts(t, p, z); !strings.Contains(k, "disk-trim-failed:zroot") || !strings.Contains(k, "the pool is resilvering") {
		t.Fatalf("alarm: %q", k)
	}
	// Retried at the next slot only.
	*now = now.Add(10 * time.Minute)
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 1 {
		t.Errorf("retried before the next slot: %d", n)
	}
	*now = now.Add(24 * time.Hour)
	z.failTrim = ""
	p.Tick(ctx)
	if n := z.ran("zpool", "trim"); n != 2 {
		t.Errorf("not retried at the next slot: %d", n)
	}
	if k := trimAlerts(t, p, z); strings.Contains(k, "disk-trim-failed") {
		t.Errorf("alarm kept after a trim that started: %s", k)
	}
	// Switching the schedule off drops a failure that no longer applies.
	z.failTrim = "cannot trim"
	*now = now.Add(24 * time.Hour)
	p.Tick(ctx)
	p.mu.Lock()
	p.set.Trim = "none"
	p.mu.Unlock()
	p.Tick(ctx)
	if k := trimAlerts(t, p, z); strings.Contains(k, "disk-trim-failed") {
		t.Errorf("alarm kept with the schedule off: %s", k)
	}
}

func TestTrimVerdictMixedPool(t *testing.T) {
	// One disk that cannot trim among one that can is still a trim to run: zpool trims what it can.
	mixed := []Dev{{Type: "disk", TrimUnsupported: true}, {Type: "disk", Trim: "COMPLETE"}}
	if v := TrimVerdict(mixed); v != "run" {
		t.Errorf("mixed pool: %s", v)
	}
	if v := TrimVerdict([]Dev{{Type: "disk", TrimUnsupported: true}, {Type: "disk", TrimUnsupported: true}}); v != "unsupported" {
		t.Errorf("none can: %s", v)
	}
	if v := TrimVerdict([]Dev{{Type: "mirror"}, {Type: "disk", Trim: "ACTIVE"}}); v != "running" {
		t.Errorf("running: %s", v)
	}
	// A pool made of files (the lab's) shows vdev_type file for its leaves.
	if v := TrimVerdict([]Dev{{Type: "file", Trim: "ACTIVE"}}); v != "running" {
		t.Errorf("a file vdev: %s", v)
	}
	if v := TrimVerdict([]Dev{{Type: "file", TrimUnsupported: true}}); v != "unsupported" {
		t.Errorf("a file vdev that cannot trim: %s", v)
	}
}

func TestLastTrimReadsZpoolAndSaysAFailureNewerThanIt(t *testing.T) {
	d, err := ParseDetail([]byte(trimJSON("COMPLETE", 0)), "zroot")
	if err != nil {
		t.Fatal(err)
	}
	got := LastTrim(d.Devices, "", time.Time{}, time.Time{})
	if got != "complete 2026-02-25T07:13:20Z, 2000 bytes trimmed, 0 errors" {
		t.Errorf("last-trim: %q", got)
	}
	if got := LastTrim(d.Devices, "boom", time.Unix(1772003600+60, 0), time.Time{}); !strings.HasPrefix(got, "failed ") || !strings.HasSuffix(got, ": boom") {
		t.Errorf("a newer failure: %q", got)
	}
	// A failure older than what zpool shows is not the last word.
	if got := LastTrim(d.Devices, "boom", time.Unix(1772003600-60, 0), time.Time{}); strings.HasPrefix(got, "failed") {
		t.Errorf("an older failure: %q", got)
	}
}

// The setting is on the scrub schedule's type and is off unless asked for, in the schema and as the subsystem
// reads it with no row.
func TestTrimScheduleIsOffByDefaultOnTheScheduleType(t *testing.T) {
	var scrub, trim *schema.Field
	for i := range platform.Disk.Fields {
		switch platform.Disk.Fields[i].Name {
		case "scrub-schedule":
			scrub = &platform.Disk.Fields[i]
		case "trim-schedule":
			trim = &platform.Disk.Fields[i]
		}
	}
	if scrub == nil || trim == nil {
		t.Fatal("the fields are missing")
	}
	if trim.Default != "none" || fmt.Sprint(trim.Type) != fmt.Sprint(scrub.Type) {
		t.Errorf("trim-schedule: default %v, type %v (scrub's %v)", trim.Default, trim.Type, scrub.Type)
	}
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	read := func(b *schema.Builder) string {
		d, err := (&PoolSub{}).Desired(&schema.Effective{Registry: reg, Config: b.Done()})
		if err != nil {
			t.Fatal(err)
		}
		return d.(PoolSettings).Trim
	}
	if got := read(schema.EmptyConfig().Edit()); got != "none" {
		t.Errorf("no row: %q", got)
	}
	// Control: a row that sets it is read.
	b := schema.EmptyConfig().Edit()
	v, err := reg.Object(platform.DiskPath).Field("trim-schedule").Type.Normalize("sun 04:00")
	if err != nil {
		t.Fatal(err)
	}
	b.Put(platform.DiskPath, schema.NewRow(schema.SingletonID, "").With("trim-schedule", v))
	if got := read(b); got != "sun 04:00" {
		t.Errorf("a row: %q", got)
	}
}

// A pool that cannot be read holds the trim alarm with the others, as it holds the scrub's.
func TestTrimAlarmIsHeldWhenThePoolCannotBeRead(t *testing.T) {
	z := &zfake{status: "not json"}
	p, _ := newPool(t, z)
	for _, a := range p.Alerts(context.Background(), PoolSettings{}) {
		if a.Kind == "disk-pool-status-unreadable" {
			for _, h := range a.Hold {
				if h == "disk-trim-failed:" {
					return
				}
			}
			t.Fatalf("held: %v", a.Hold)
		}
	}
	t.Fatal("no unreadable alarm")
}

// A trim that has not run for two periods of the schedule is said, whatever the cause: a slot that
// passed while the core was down is not caught up (A-4053). Controls: a recent one, a trim
// running now, a pool that was never trimmed (not overdue until it could have been), a schedule of none,
// and a disk that cannot trim.
func TestTrimOverdueIsSaid(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) int64 { return now.Add(-d).Unix() }
	day := 24 * time.Hour
	cases := []struct {
		name  string
		sched string
		devs  []Dev
		want  bool
	}{
		{"weekly, 30 days ago", "sun 04:00", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(30 * day)}}, true},
		{"weekly, 3 days ago (control)", "sun 04:00", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(3 * day)}}, false},
		{"weekly, 13 days ago (control, under two periods)", "sun 04:00", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(13 * day)}}, false},
		{"a trim running now (control)", "sun 04:00", []Dev{{Type: "disk", Trim: "ACTIVE", TrimTime: ago(30 * day)}}, false},
		{"suspended and old", "sun 04:00", []Dev{{Type: "disk", Trim: "SUSPENDED", TrimTime: ago(30 * day)}}, true},
		{"never trimmed (control)", "sun 04:00", []Dev{{Type: "disk", Trim: "NONE"}}, false},
		{"no schedule (control)", "none", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(300 * day)}}, false},
		{"monthly, 40 days ago (control)", "first-sat 03:00", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(40 * day)}}, false},
		{"monthly, 70 days ago", "first-sat 03:00", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(70 * day)}}, true},
		{"a disk that cannot trim (control)", "sun 04:00", []Dev{{Type: "disk", TrimUnsupported: true, TrimTime: ago(300 * day)}}, false},
		{"one disk old, one recent (control)", "sun 04:00", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(30 * day)}, {Type: "disk", Trim: "COMPLETE", TrimTime: ago(day)}}, false},
	}
	// The core's own start of a trim counts, whatever zpool reports yet (control).
	if _, ok := TrimOverdue("zroot", "sun 04:00", []Dev{{Type: "disk", Trim: "COMPLETE", TrimTime: ago(30 * day)}}, now.Add(-day), now); ok {
		t.Error("a trim the core started yesterday is overdue")
	}
	for _, c := range cases {
		a, ok := TrimOverdue("zroot", c.sched, c.devs, time.Time{}, now)
		if ok != c.want {
			t.Errorf("%s: overdue %v, want %v (%+v)", c.name, ok, c.want, a)
		}
		if ok && a.Kind != "disk-trim-failed:zroot" {
			t.Errorf("%s: kind %q", c.name, a.Kind)
		}
	}
}

// The pool's alarms carry the overdue trim: a pool whose last trim is older than two periods of the
// weekly schedule says so, and the same pool on a monthly schedule, where it is not yet two periods, says nothing.
func TestTrimOverdueAlarmIsRaisedByTheSubsystem(t *testing.T) {
	p, z, now := trimPool(t, trimJSON("COMPLETE", 0), "sun 04:00")
	if k := trimAlerts(t, p, z); strings.Contains(k, "disk-trim-failed") {
		t.Errorf("control: a weekly schedule and a trim from 11 days ago is not overdue: %q", k)
	}
	*now = now.Add(10 * 24 * time.Hour) // the trim is 21 days old
	if k := trimAlerts(t, p, z); !strings.Contains(k, "disk-trim-failed:zroot") || !strings.Contains(k, "days ago") {
		t.Errorf("no overdue alarm for a weekly schedule and a trim from 21 days ago: %q", k)
	}
	p, z, now = trimPool(t, trimJSON("COMPLETE", 0), "first-sun 04:00")
	*now = now.Add(10 * 24 * time.Hour)
	if k := trimAlerts(t, p, z); strings.Contains(k, "disk-trim-failed") {
		t.Errorf("control: a monthly schedule is not overdue after 21 days: %q", k)
	}
}

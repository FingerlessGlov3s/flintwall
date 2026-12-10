package disk

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// poolJSON is zpool status -j --json-int for a two-disk mirror, with the parts a test changes.
func poolJSON(state, scanFn, scanState string, repaired, scanErrs int, dataErrs string) string {
	return fmt.Sprintf(`{"output_version":{"command":"zpool status","vers_major":0,"vers_minor":1},"pools":{"zroot":{"name":"zroot","state":"%s",
"status":"One or more devices has been taken offline.","action":"Online the device using zpool online.",%s
"scan_stats":{"function":"%s","state":"%s","start_time":1772000000,"end_time":1772003600,"to_examine":1000,"examined":500,"processed":%d,"errors":%d},
"vdevs":{"zroot":{"name":"zroot","vdev_type":"root","state":"%s","read_errors":0,"write_errors":0,"checksum_errors":0,"vdevs":{
"mirror-0":{"name":"mirror-0","vdev_type":"mirror","state":"%s","read_errors":0,"write_errors":0,"checksum_errors":0,"vdevs":{
"sda2":{"name":"sda2","vdev_type":"disk","path":"/dev/sda2","state":"ONLINE","read_errors":0,"write_errors":0,"checksum_errors":0,"slow_ios":0},
"sdb2":{"name":"sdb2","vdev_type":"disk","path":"/dev/sdb2","state":"OFFLINE","read_errors":2,"write_errors":0,"checksum_errors":1,"slow_ios":3}}}}}}}}}`,
		state, dataErrs, scanFn, scanState, repaired, scanErrs, state, state)
}

type zfake struct {
	mu     sync.Mutex
	status string // zpool status -j
	list   string // zpool list -Hp
	props  map[string]string
	quotas map[string]string
	used   string // zfs list -Hp
	calls  [][]string
	fail   map[string]bool // program "zpool" or "zfs" exiting 1 with nothing
	block  chan struct{}   // a call to zpool scrub waits on it
	failTrim string // zpool trim exits 1 with this said
}

func (z *zfake) exec(ctx context.Context, name string, args ...string) ([]byte, error) {
	z.mu.Lock()
	z.calls = append(z.calls, append([]string{name}, args...))
	fail, block := z.fail[name], z.block
	z.mu.Unlock()
	if fail {
		return nil, errors.New("exit status 1")
	}
	if name == "zpool" && args[0] == "trim" && z.failTrim != "" {
		return []byte(z.failTrim), errors.New("exit status 2")
	}
	switch {
	case name == "zpool" && args[0] == "status":
		return []byte(z.status), nil
	case name == "zpool" && args[0] == "list":
		return []byte(z.list), nil
	case name == "zpool" && args[0] == "get":
		var b strings.Builder
		for _, k := range strings.Split(args[4], ",") {
			if v, ok := z.props[k]; ok {
				fmt.Fprintf(&b, "%s\t%s\n", k, v)
			}
		}
		return []byte(b.String()), nil
	case name == "zfs" && args[0] == "get":
		var b strings.Builder
		for _, ds := range args[5:] {
			fmt.Fprintf(&b, "%s\t%s\n", ds, z.quotas[ds])
		}
		return []byte(b.String()), nil
	case name == "zfs" && args[0] == "list":
		return []byte(z.used), nil
	case name == "zpool" && args[0] == "scrub" && block != nil:
		<-block
	}
	return []byte("ok\n"), nil
}

func (z *zfake) ran(prefix ...string) int {
	z.mu.Lock()
	defer z.mu.Unlock()
	n := 0
	for _, c := range z.calls {
		if len(c) >= len(prefix) && strings.Join(c[:len(prefix)], " ") == strings.Join(prefix, " ") {
			n++
		}
	}
	return n
}

func newPool(t *testing.T, z *zfake) (*PoolSub, *time.Time) {
	now := time.Date(2026, 3, 7, 3, 0, 0, 0, time.UTC) // a Saturday
	dir := t.TempDir()
	d := New(Options{Dir: dir, Zpool: "zpool", Exec: z.exec, Now: func() time.Time { return now }, Log: nil})
	arc := filepath.Join(dir, "arc")
	os.WriteFile(arc, []byte("1073741824\n"), 0o644)
	mem := filepath.Join(dir, "meminfo")
	os.WriteFile(mem, []byte("MemTotal:        4194304 kB\n"), 0o644)
	p := NewPool(d, PoolOptions{Zfs: "zfs", ArcParam: arc, MemInfo: mem, ArcStats: filepath.Join(dir, "none"), ArcBoot: filepath.Join(dir, "arc-boot")})
	return p, &now
}

func TestParseDetail(t *testing.T) {
	d, err := ParseDetail([]byte(poolJSON("DEGRADED", "SCRUB", "FINISHED", 4096, 2, `"error_count":0,`)), "zroot")
	if err != nil {
		t.Fatal(err)
	}
	if d.State != "DEGRADED" || d.Action == "" || d.Scan.Function != "SCRUB" || d.Scan.Repaired != 4096 || d.Scan.Errors != 2 || d.Scan.End != 1772003600 {
		t.Errorf("%+v", d)
	}
	var sdb *Dev
	for i := range d.Devices {
		if d.Devices[i].Name == "sdb2" {
			sdb = &d.Devices[i]
		}
	}
	if sdb == nil || sdb.State != "OFFLINE" || sdb.Read != 2 || sdb.Checksum != 1 || sdb.Slow != 3 {
		t.Errorf("sdb2: %+v", sdb)
	}
	if d.DataErrors != "" {
		t.Errorf("no data errors expected: %q", d.DataErrors)
	}
	d, _ = ParseDetail([]byte(poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":3,`)), "zroot")
	if d.DataErrors == "" {
		t.Error("3 permanent errors were not read")
	}
	if _, err := ParseDetail([]byte("not json"), "zroot"); err == nil {
		t.Error("text instead of JSON")
	}
	if _, err := ParseDetail([]byte(`{"pools":{}}`), "zroot"); err == nil {
		t.Error("a missing pool")
	}
}

func kind(a []recon.Alert) map[string]string {
	m := map[string]string{}
	for _, x := range a {
		m[x.Kind] = x.Severity
	}
	return m
}

func TestSpaceAndQuotaAlarms(t *testing.T) {
	for _, c := range []struct {
		pct  int64
		want string
	}{{79, ""}, {80, "warning"}, {94, "warning"}, {95, "error"}, {100, "error"}} {
		a, ok := SpaceAlert("zroot", 1000, c.pct*10, 80)
		if (c.want == "") == ok || a.Severity != c.want {
			t.Errorf("%d%%: %v %q", c.pct, ok, a.Severity)
		}
	}
	for _, c := range []struct {
		pct  int64
		want string
	}{{89, ""}, {90, "warning"}, {97, "warning"}, {98, "error"}} {
		a, ok := QuotaAlert("zroot/data/log", c.pct, 100)
		if (c.want == "") == ok || a.Severity != c.want {
			t.Errorf("quota %d%%: %v %q", c.pct, ok, a.Severity)
		}
	}
	if _, ok := QuotaAlert("zroot/data/log", 100, 0); ok {
		t.Error("no quota is nothing to be near")
	}
}

func TestPoolAlerts(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`), list: "zroot\t1000\t850\n",
		used: "zroot/data/log\t960\t1000\nzroot/data/metrics\t10\t1000\n"}
	p, now := newPool(t, z)
	ctx := context.Background()
	set := PoolSettings{Scrub: "first-sat 03:00", SpaceWarn: 80}
	*now = time.Unix(1772003600, 0).Add(24 * time.Hour)
	k := kind(p.Alerts(ctx, set))
	if k["disk-space:zroot"] != "warning" || k["disk-quota:zroot/data/log"] != "warning" {
		t.Errorf("space and quota: %v", k)
	}
	if k["disk-quota:zroot/data/metrics"] != "" || k["disk-data-errors:zroot"] != "" || k["disk-scrub-repaired:zroot"] != "" || k["disk-scrub-overdue:zroot"] != "" {
		t.Errorf("a clean pool raised more: %v", k)
	}
	// Permanent errors, and a scrub that repaired.
	z.status = poolJSON("ONLINE", "SCRUB", "FINISHED", 8192, 0, `"error_count":2,`)
	k = kind(p.Alerts(ctx, set))
	if k["disk-data-errors:zroot"] != "error" || k["disk-scrub-repaired:zroot"] != "warning" {
		t.Errorf("errors: %v", k)
	}
	// Overdue: a monthly schedule is overdue after 62 days, and not at 61.
	z.status = poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)
	*now = time.Unix(1772003600, 0).Add(61 * 24 * time.Hour)
	if k = kind(p.Alerts(ctx, set)); k["disk-scrub-overdue:zroot"] != "" {
		t.Errorf("61 days: %v", k)
	}
	*now = time.Unix(1772003600, 0).Add(63 * 24 * time.Hour)
	if k = kind(p.Alerts(ctx, set)); k["disk-scrub-overdue:zroot"] != "warning" {
		t.Errorf("63 days: %v", k)
	}
	// A pool that cannot be read keeps what was raised, and says so.
	z.fail = map[string]bool{"zpool": true}
	a := p.Alerts(ctx, set)
	if len(a) != 1 || a[0].Kind != "disk-pool-status-unreadable" || len(a[0].Hold) == 0 {
		t.Errorf("unreadable: %+v", a)
	}
}

func TestZpoolArgs(t *testing.T) {
	part := func(d string) (string, error) {
		if d == "serial:BBB" {
			return "/dev/sdb2", nil
		}
		return "", errors.New("E-DISK-6: not a disk of the pool")
	}
	cases := []struct {
		name string
		args map[string]any
		want string
	}{
		{"scrub", nil, "scrub zroot"},
		{"scrub", map[string]any{"action": "pause"}, "scrub -p zroot"},
		{"scrub", map[string]any{"action": "stop"}, "scrub -s zroot"},
		{"trim", map[string]any{"action": "stop"}, "trim -s zroot"},
		{"trim", nil, "trim zroot"},
		{"clear", nil, "clear zroot"},
		{"clear", map[string]any{"disk": "serial:BBB"}, "clear zroot /dev/sdb2"},
		{"offline", map[string]any{"disk": "serial:BBB"}, "offline zroot /dev/sdb2"},
		{"offline", map[string]any{"disk": "serial:BBB", "temporary": true}, "offline -t zroot /dev/sdb2"},
		{"online", map[string]any{"disk": "serial:BBB", "expand": true}, "online -e zroot /dev/sdb2"},
		{"online", map[string]any{"disk": "serial:BBB"}, "online zroot /dev/sdb2"},
		{"history", nil, "history zroot"},
	}
	for _, c := range cases {
		got, err := ZpoolArgs("zroot", c.name, c.args, part)
		if err != nil || strings.Join(got, " ") != c.want {
			t.Errorf("%s %v: %v %v, want %q", c.name, c.args, got, err, c.want)
		}
	}
	for _, c := range []struct {
		name string
		args map[string]any
	}{{"scrub", map[string]any{"action": "bogus"}}, {"offline", map[string]any{"disk": "serial:ZZZ"}}, {"online", map[string]any{}}, {"nonsense", nil}} {
		if got, err := ZpoolArgs("zroot", c.name, c.args, part); err == nil {
			t.Errorf("%s %v was accepted: %v", c.name, c.args, got)
		}
	}
}

func TestOnePoolActionAtATime(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`), block: make(chan struct{})}
	p, _ := newPool(t, z)
	ctx := context.Background()
	done := make(chan error, 1)
	go func() { _, err := p.Action(ctx, "", "scrub", nil, "", nil); done <- err }()
	for i := 0; i < 200 && z.ran("zpool", "scrub") == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	_, err := p.Action(ctx, "", "trim", nil, "", nil)
	var pr *schema.Problem
	if !errors.As(err, &pr) || pr.Code != "E-DISK-7" || !strings.Contains(pr.Message, "scrub") {
		t.Fatalf("a second action: %v", err)
	}
	close(z.block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	// Control: with the first finished, the same action runs.
	if _, err := p.Action(ctx, "", "trim", nil, "", nil); err != nil || z.ran("zpool", "trim") != 1 {
		t.Errorf("after: %v, %d trims", err, z.ran("zpool", "trim"))
	}
}

func TestDetachRefusesTheLastDisk(t *testing.T) {
	one, _ := ParseDetail([]byte(strings.Replace(poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`),
		`"sdb2":{"name":"sdb2","vdev_type":"disk","path":"/dev/sdb2"`, `"sdb2":{"name":"sdb2","vdev_type":"file","path":"sdb2"`, 1)), "zroot")
	var pr *schema.Problem
	if err := CheckLastDisk(one); !errors.As(err, &pr) || pr.Code != "E-DISK-3" {
		t.Errorf("one disk: %v", one.Devices)
	}
	two, _ := ParseDetail([]byte(poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)), "zroot")
	if err := CheckLastDisk(two); err != nil {
		t.Errorf("a mirror: %v", err)
	}
	// Through the action: nothing is run as root for the refused one.
	z := &zfake{status: strings.Replace(poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`), `"vdev_type":"disk","path":"/dev/sdb2"`, `"vdev_type":"file","path":"sdb2"`, 1)}
	p, _ := newPool(t, z)
	ran := 0
	p.d.o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "fw-platform" {
			ran++
		}
		return z.exec(ctx, name, args...)
	}
	p.o.FWPlatform = "fw-platform"
	if _, err := p.Action(context.Background(), "", "detach", nil, "", map[string]any{"disk": "serial:AAA"}); !errors.As(err, &pr) || ran != 0 {
		t.Errorf("detach of the last disk: %v, fw-platform ran %d times", err, ran)
	}
	z.status = poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)
	if _, err := p.Action(context.Background(), "", "detach", nil, "", map[string]any{"disk": "serial:AAA"}); err != nil || ran != 1 {
		t.Errorf("detach from a mirror: %v, fw-platform ran %d times", err, ran)
	}
	p.o.FWPlatform = ""
	if _, err := p.Action(context.Background(), "", "attach", nil, "", map[string]any{"new": "serial:CCC"}); err == nil {
		t.Error("attach with no fw-platform must say so")
	}
}

func TestResolveAutos(t *testing.T) {
	s := PoolSettings{Autotrim: "auto", Failmode: "continue", Autoexpand: true, MetricsQuota: 512 << 20}
	r := resolve(s, 100<<30, 4<<30, true, true)
	if r.Autotrim != "on" || r.LogQuota != 5<<30 || r.Arc != 512<<20 || r.Autoexpand != "on" || r.Failmode != "continue" {
		t.Errorf("SSDs: %+v", r)
	}
	if r = resolve(s, 100<<30, 4<<30, false, true); r.Autotrim != "off" {
		t.Errorf("a spinning disk: %+v", r)
	}
	if r = resolve(s, 100<<30, 4<<30, false, false); r.Autotrim != "" || len(r.Skip) != 1 {
		t.Errorf("no drive read must leave autotrim alone: %+v", r)
	}
	s.Autotrim, s.LogQuota, s.ArcMax = "no", 1<<30, 300<<20
	if r = resolve(s, 100<<30, 4<<30, true, true); r.Autotrim != "off" || r.LogQuota != 1<<30 || r.Arc != 300<<20 {
		t.Errorf("explicit: %+v", r)
	}
	for ram, want := range map[int64]int64{1 << 30: 256 << 20, 4 << 30: 512 << 20, 64 << 30: 1 << 30} {
		if got := AutoArc(ram); got != want {
			t.Errorf("AutoArc(%d) = %d, want %d", ram, got, want)
		}
	}
}

func TestPlanAndApplyPutRightWhatDiffers(t *testing.T) {
	z := &zfake{props: map[string]string{"autotrim": "on", "autoexpand": "off", "failmode": "wait", "size": "107374182400"},
		quotas: map[string]string{"zroot/data/log": "1000", "zroot/data/metrics": "536870912"}}
	p, _ := newPool(t, z)
	ctx := context.Background()
	want := PoolSettings{Scrub: "first-sat 03:00", SpaceWarn: 80, MetricsQuota: 512 << 20, Autotrim: "yes", Failmode: "continue", Autoexpand: true}
	ops := p.Plan(want, PoolSettings{})
	if len(ops) != 1 {
		t.Fatalf("%v", ops)
	}
	for _, f := range []string{"autoexpand=on", "failmode=continue", "quota data/log=5368709120", "arc-max=536870912"} {
		if !strings.Contains(ops[0].Detail, f) {
			t.Errorf("%q is not in %q", f, ops[0].Detail)
		}
	}
	if strings.Contains(ops[0].Detail, "autotrim") || strings.Contains(ops[0].Detail, "metrics") {
		t.Errorf("what was right was touched: %q", ops[0].Detail)
	}
	if err := p.Apply(ctx, ops); err != nil {
		t.Fatal(err)
	}
	if z.ran("zpool", "set", "failmode=continue", "zroot") != 1 || z.ran("zpool", "set", "autoexpand=on", "zroot") != 1 ||
		z.ran("zfs", "set", "quota=5368709120", "zroot/data/log") != 1 || z.ran("zpool", "set", "autotrim=on") != 0 {
		t.Errorf("calls: %v", z.calls)
	}
	if b, _ := os.ReadFile(p.o.ArcParam); strings.TrimSpace(string(b)) != "536870912" {
		t.Errorf("arc: %q", b)
	}
	// Now the pool has it: nothing to do (don't disturb what didn't change).
	z.props["autoexpand"], z.props["failmode"] = "on", "continue"
	z.quotas["zroot/data/log"] = "5368709120"
	a, _ := p.Actual(ctx)
	if ops = p.Plan(want, a); len(ops) != 0 {
		t.Errorf("a second plan: %v", ops)
	}
	if d := p.Verify(ctx, want); len(d) != 0 {
		t.Errorf("drift: %v", d)
	}
	// A property changed from outside is seen.
	z.props["failmode"] = "wait"
	if d := p.Verify(ctx, want); len(d) != 1 || d[0].Field != "failmode" {
		t.Errorf("drift not seen: %v", d)
	}
	// A zpool that fails makes Apply fail, not pass.
	z.fail = map[string]bool{"zpool": true}
	if err := p.Apply(ctx, []recon.Op{{Data: poolOp{Set: want, Zpool: map[string]string{"failmode": "continue"}}}}); err == nil {
		t.Error("a failing zpool set was not reported")
	}
}

func TestScrubSchedule(t *testing.T) {
	lon, err := time.LoadLocation("Europe/London")
	if err != nil {
		t.Skip("no zone database")
	}
	// first-sat 03:00 on 2026-03-07; London is on GMT, then BST from 2026-03-29.
	since := time.Date(2026, 3, 7, 2, 59, 0, 0, lon)
	if ScrubDue("first-sat 03:00", since, time.Date(2026, 3, 7, 2, 59, 30, 0, lon), lon) {
		t.Error("due a minute early")
	}
	if !ScrubDue("first-sat 03:00", since, time.Date(2026, 3, 7, 3, 0, 0, 0, lon), lon) {
		t.Error("not due at the slot")
	}
	// A slot that falls across the clocks changing: the first Saturday of April 2026 is the 4th, in BST.
	since = time.Date(2026, 4, 4, 1, 59, 0, 0, time.UTC)
	if ScrubDue("first-sat 03:00", since, time.Date(2026, 4, 4, 1, 59, 30, 0, time.UTC), lon) {
		t.Error("03:00 BST is 02:00 UTC: not due at 01:59:30 UTC")
	}
	if !ScrubDue("first-sat 03:00", since, time.Date(2026, 4, 4, 2, 0, 0, 0, time.UTC), lon) {
		t.Error("03:00 BST is 02:00 UTC: due then")
	}
	if ScrubDue("none", since, since.Add(1000*time.Hour), lon) {
		t.Error("none is none")
	}
	if got := NextScrub("first-sat 03:00", time.Date(2026, 3, 8, 0, 0, 0, 0, time.UTC), time.UTC); got != "2026-04-04T03:00:00Z" {
		t.Errorf("next: %q", got)
	}
}

func TestTickStartsTheScrubOnceAndWaits(t *testing.T) {
	t.Setenv("TZ", "UTC")
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p, now := newPool(t, z)
	ctx := context.Background()
	set := PoolSettings{Scrub: "first-sat 03:00", AvoidScrub: true}
	p.set, p.applied = set, true
	*now = time.Date(2026, 3, 7, 2, 55, 0, 0, time.UTC)
	p.Tick(ctx) // the first look only notes the time
	*now = time.Date(2026, 3, 7, 3, 1, 0, 0, time.UTC)
	// A long self-test is running: the scrub waits.
	p.d.readings["AAA"] = Reading{Serial: "AAA", TestInProgress: "Extended offline"}
	p.Tick(ctx)
	if z.ran("zpool", "scrub") != 0 {
		t.Fatal("started with a long test running")
	}
	// After a day of waiting it runs anyway.
	*now = now.Add(25 * time.Hour)
	p.Tick(ctx)
	if z.ran("zpool", "scrub") != 1 {
		t.Fatalf("did not start after the wait: %v", z.calls)
	}
	// And not twice in a row for the one slot, nor after a clock step back and forward.
	*now = now.Add(time.Minute)
	p.Tick(ctx)
	*now = now.Add(-10 * time.Hour)
	p.Tick(ctx)
	*now = now.Add(10*time.Hour + time.Minute)
	p.Tick(ctx)
	if z.ran("zpool", "scrub") != 1 {
		t.Errorf("a second scrub: %v", z.calls)
	}
	// Control: with no long test and the slot due, it starts at once.
	z2 := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p2, now2 := newPool(t, z2)
	p2.set, p2.applied = set, true
	*now2 = time.Date(2026, 3, 7, 2, 55, 0, 0, time.UTC)
	p2.Tick(ctx)
	*now2 = time.Date(2026, 3, 7, 3, 1, 0, 0, time.UTC)
	p2.Tick(ctx)
	if z2.ran("zpool", "scrub") != 1 {
		t.Errorf("the control did not start: %v", z2.calls)
	}
	// A scrub already running is left alone.
	z3 := &zfake{status: poolJSON("ONLINE", "SCRUB", "SCANNING", 0, 0, `"error_count":0,`)}
	p3, now3 := newPool(t, z3)
	p3.set, p3.applied = set, true
	*now3 = time.Date(2026, 3, 7, 2, 55, 0, 0, time.UTC)
	p3.Tick(ctx)
	*now3 = time.Date(2026, 3, 7, 3, 1, 0, 0, time.UTC)
	p3.Tick(ctx)
	if z3.ran("zpool", "scrub") != 0 {
		t.Errorf("started over a running scrub: %v", z3.calls)
	}
}

func TestStatusReadsThePool(t *testing.T) {
	z := &zfake{status: poolJSON("DEGRADED", "SCRUB", "FINISHED", 4096, 2, `"error_count":0,`), props: map[string]string{"size": "100", "guid": "123", "ashift": "12"}}
	p, _ := newPool(t, z)
	p.d.readings["AAA"] = Reading{Serial: "AAA", Device: "/dev/sdb"}
	st, err := p.Status(context.Background(), schema.EffRow{})
	if err != nil {
		t.Fatal(err)
	}
	if st["state"] != "degraded" || st["guid"] != "123" || st["ashift"] != int64(12) || st["action"] == "" {
		t.Errorf("%v", st)
	}
	if !strings.Contains(fmt.Sprint(st["last-scrub"]), "repaired 4096 bytes, 2 errors") {
		t.Errorf("last-scrub: %v", st["last-scrub"])
	}
	found := false
	for _, l := range layoutLines(st) {
		if strings.Contains(l, "sdb2 offline") && strings.Contains(l, "serial AAA") && strings.Contains(l, "3 slow I/Os") && strings.Contains(l, "checksum 1") {
			found = true
		}
	}
	if !found {
		t.Errorf("layout: %v", st["layout"])
	}
	z.fail = map[string]bool{"zpool": true}
	if _, err := p.Status(context.Background(), schema.EffRow{}); err == nil {
		t.Error("an unreadable pool must be an error, not an empty status")
	}
}

// reserveFake scripts a pool's size and use, and the image's reserve dataset.
type reserveFake struct {
	mu         sync.Mutex
	size       int64
	alloc      int64
	avail      int64
	reserve    string // refreservation value, or "none"
	failSet    bool
	calls      []string
	dataset    string
	hasReserve bool
}

func (r *reserveFake) exec(_ context.Context, name string, args ...string) ([]byte, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	r.calls = append(r.calls, line)
	switch {
	case name == "zpool" && args[0] == "list":
		return []byte(fmt.Sprintf("zroot\t%d\t%d\n", r.size, r.alloc)), nil
	case name == "zfs" && args[0] == "list" && strings.Contains(line, "avail"):
		return []byte(fmt.Sprintf("%d\n", r.avail)), nil
	case name == "zfs" && args[0] == "get" && strings.Contains(line, "refreservation"):
		if !r.hasReserve {
			return nil, errors.New("dataset does not exist")
		}
		v := r.reserve
		if v == "none" {
			v = "0"
		}
		return []byte(v + "\n"), nil
	case name == "zfs" && args[0] == "set":
		if r.failSet {
			return []byte("out of space\n"), errors.New("exit status 1")
		}
		r.reserve = strings.TrimPrefix(args[1], "refreservation=")
		return []byte("ok\n"), nil
	case name == "zpool" && args[0] == "status":
		return []byte(poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)), nil
	}
	return []byte("ok\n"), nil
}

func (r *reserveFake) set(f func()) { r.mu.Lock(); defer r.mu.Unlock(); f() }

func (r *reserveFake) sets() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, c := range r.calls {
		if strings.HasPrefix(c, "zfs set") {
			n++
		}
	}
	return n
}

// DISK-FULL-1: a pool that is nearly full gives the image's reserve back, with a critical alarm saying
// so, and takes it again once use is below the warning level; the record survives a restart. Controls: a
// pool that is only warm, a pool with no reserve, and a pool whose set fails release nothing.
func TestAFullPoolGivesItsReserveBack(t *testing.T) {
	const gb = int64(1 << 30)
	z := &reserveFake{size: 64 * gb, alloc: 40 * gb, avail: 22 * gb, reserve: "536870912", hasReserve: true}
	d := New(Options{Dir: t.TempDir(), Zpool: "zpool", Exec: z.exec, Now: func() time.Time { return time.Date(2026, 3, 7, 3, 0, 0, 0, time.UTC) }})
	p := NewPool(d, PoolOptions{Zfs: "zfs"})
	p.set = PoolSettings{SpaceWarn: 80}
	ctx := context.Background()

	// Control: 40 of 64 GB is nothing to act on.
	p.Tick(ctx)
	if z.sets() != 0 || p.reserveReleased() != nil {
		t.Fatalf("a pool at 62%% released its reserve: %v", z.calls)
	}
	// Control: 85% is past the warning level and short of the error level.
	z.set(func() { z.alloc, z.avail = 54*gb+gb/2, 8*gb })
	p.Tick(ctx)
	if z.sets() != 0 {
		t.Fatalf("a pool at 85%% released its reserve")
	}
	// The error level: 96% allocated.
	z.set(func() { z.alloc, z.avail = 61*gb+gb/2, 1500*(1<<20) })
	p.Tick(ctx)
	if z.reserve != "none" || z.sets() != 1 {
		t.Fatalf("at 96%% the reserve is %q after %d sets: %v", z.reserve, z.sets(), z.calls)
	}
	rel := p.reserveReleased()
	if rel == nil || rel.Bytes != 536870912 || rel.Dataset != "zroot/reserved" {
		t.Fatalf("what was released isn't kept: %+v", rel)
	}
	al := kind(p.Alerts(ctx, p.set))
	if al["disk-reserve-released:zroot"] != "critical" {
		t.Errorf("no critical alarm: %v", al)
	}
	// Still full: nothing more is done, and the alarm stands.
	p.Tick(ctx)
	if z.sets() != 1 {
		t.Errorf("a second release: %v", z.calls)
	}
	// A restart: a new subsystem on the same directory still knows.
	p2 := NewPool(New(Options{Dir: d.o.Dir, Zpool: "zpool", Exec: z.exec, Now: d.o.Now}), PoolOptions{Zfs: "zfs"})
	if p2.reserveReleased() == nil {
		t.Fatal("the release was forgotten across a restart")
	}
	// Data is deleted, but the pool is still above the warning level: the reserve stays released.
	z.set(func() { z.alloc, z.avail = 54*gb+gb/2, 8*gb })
	p2.set = PoolSettings{SpaceWarn: 80}
	p2.Tick(ctx)
	if z.reserve != "none" {
		t.Errorf("the reserve was taken again at 85%%: %q", z.reserve)
	}
	// Below the warning level it is taken again, and the alarm ends.
	z.set(func() { z.alloc, z.avail = 30*gb, 32*gb })
	p2.Tick(ctx)
	if z.reserve != "536870912" || p2.reserveReleased() != nil {
		t.Errorf("the reserve wasn't taken again: %q, %+v", z.reserve, p2.reserveReleased())
	}
	if al := kind(p2.Alerts(ctx, p2.set)); al["disk-reserve-released:zroot"] != "" {
		t.Errorf("the alarm stands: %v", al)
	}

	// Control: a pool with no reserve dataset, and one with the reserve already off, release nothing.
	for name, mk := range map[string]func(*reserveFake){"no dataset": func(r *reserveFake) { r.hasReserve = false }, "already off": func(r *reserveFake) { r.reserve = "none" }} {
		z2 := &reserveFake{size: 64 * gb, alloc: 62 * gb, avail: gb / 2, reserve: "536870912", hasReserve: true}
		mk(z2)
		q := NewPool(New(Options{Dir: t.TempDir(), Zpool: "zpool", Exec: z2.exec}), PoolOptions{Zfs: "zfs"})
		q.Tick(ctx)
		if z2.sets() != 0 || q.reserveReleased() != nil {
			t.Errorf("%s: %v", name, z2.calls)
		}
	}
	// Control: a set that fails leaves no record, so no alarm for a release that didn't happen.
	z3 := &reserveFake{size: 64 * gb, alloc: 62 * gb, avail: gb / 2, reserve: "536870912", hasReserve: true, failSet: true}
	q := NewPool(New(Options{Dir: t.TempDir(), Zpool: "zpool", Exec: z3.exec}), PoolOptions{Zfs: "zfs"})
	q.Tick(ctx)
	if q.reserveReleased() != nil {
		t.Error("a failed release was recorded")
	}
}

// The small pool: 16 GB, where the reserve and ZFS's slop space stop writes at about 93% and the 95%
// level is never reached. Under 2% available to writers is full too.
func TestReserveWantedOnASmallPool(t *testing.T) {
	const gb = int64(1 << 30)
	for _, c := range []struct {
		name               string
		size, alloc, avail int64
		want               bool
	}{
		{"16 GB at 93%, writers have nothing", 16 * gb, 14*gb + gb*7/8, 0, true},
		{"16 GB at 70%", 16 * gb, 11 * gb, 4 * gb, false},
		{"64 GB at 96%", 64 * gb, 61*gb + gb/2, 3 * gb, true},
		{"64 GB at 94% with room", 64 * gb, 60 * gb, 2 * gb, false},
		{"no size read", 0, 0, 0, false},
	} {
		if got := ReserveWanted(c.size, c.alloc, c.avail); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// A pool with no room for the note of the release is the case the release is for: it still happens, it is
// held in memory, and the alarm is raised from it.
func TestReserveReleasedEvenIfItsNoteCannotBeKept(t *testing.T) {
	const gb = int64(1 << 30)
	z := &reserveFake{size: 64 * gb, alloc: 62 * gb, avail: gb / 2, reserve: "536870912", hasReserve: true}
	dir := filepath.Join(t.TempDir(), "afile")
	os.WriteFile(dir, []byte("x"), 0o600) // a directory that can't be made: the note can't be written
	p := NewPool(New(Options{Dir: dir, Zpool: "zpool", Exec: z.exec}), PoolOptions{Zfs: "zfs"})
	p.Tick(context.Background())
	if z.reserve != "none" {
		t.Fatalf("the reserve stayed: %q", z.reserve)
	}
	if rel := p.reserveReleased(); rel == nil || rel.Bytes != 536870912 {
		t.Fatalf("not held in memory: %+v", rel)
	}
	if kind(p.Alerts(context.Background(), PoolSettings{}))["disk-reserve-released:zroot"] != "critical" {
		t.Error("no alarm")
	}
	// Taken again below the warning level, the memory cleared.
	z.set(func() { z.alloc, z.avail = 20*gb, 40*gb })
	p.Tick(context.Background())
	if z.reserve != "536870912" || p.reserveReleased() != nil {
		t.Errorf("%q %+v", z.reserve, p.reserveReleased())
	}
}

// A pool action's disk was matched to the pool's devices by prefix, so `/dev/` or `/` named the
// first disk of the pool. The name must be a whole disk, equal to the pool device's disk. Through the
// action's own resolver (the pool JSON names /dev/sda2 and /dev/sdb2).
func TestPoolActionDiskMustBeAWholeDisk(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p, _ := newPool(t, z)
	part := p.partOf(context.Background())
	// Controls: the whole disks the pool has resolve, by name and by serial, to their partitions.
	for in, want := range map[string]string{"/dev/sdb": "/dev/sdb2", "/dev/sda": "/dev/sda2"} {
		if got, err := part(in); err != nil || got != want {
			t.Errorf("%s: %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"/", "/dev", "/dev/", "/dev/s", "/dev/sd", "/dev/sdb2", "/dev/sdb2/", "sdb", "/dev/sdc", "/dev/sdb ", "/dev/../dev/sdb"} {
		if got, err := part(bad); err == nil {
			t.Errorf("%q was taken to mean %q", bad, got)
		}
	}
}

func TestWholeDiskOfAPartition(t *testing.T) {
	for in, want := range map[string]string{"/dev/sda2": "/dev/sda", "/dev/vdb1": "/dev/vdb", "/dev/nvme0n1p2": "/dev/nvme0n1", "/dev/mmcblk0p2": "/dev/mmcblk0"} {
		if got := wholeDisk(in); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}

// With two disks reporting one serial kept as two readings, a pool action naming the serial is
// refused as ambiguous, where before it went to whichever was read last. The control is a serial one disk
// reports, which is found.
func TestPartOfRefusesASerialTwoDisksReport(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p, _ := newPool(t, z)
	a := Reading{Serial: "TWIN", Device: "/dev/sda"}
	b := Reading{Serial: "TWIN", Device: "/dev/sdb"}
	readings := map[string]Reading{}
	put(readings, a)
	put(readings, b)
	put(readings, Reading{Serial: "SOLO", Device: "/dev/sdb"})
	p.d.readings = readings
	if len(readings) != 3 {
		t.Fatalf("the readings: %v", readings)
	}
	if _, err := p.partOf(context.Background())("serial:TWIN"); err == nil || !strings.Contains(err.Error(), "2 disks report") {
		t.Errorf("a shared serial: %v", err)
	}
	if part, err := p.partOf(context.Background())("serial:SOLO"); err != nil {
		t.Logf("control reached the pool lookup: %v %s", err, part)
	} else if !strings.HasPrefix(part, "/dev/") {
		t.Errorf("control: %s", part)
	}
}

// A mirror member that has gone from the machine is still a disk of the pool, with its path as
// zpool last had it or with none and only a number, so the pool is not taken for a one-disk pool and
// the detach refused as the last disk. The control above is a pool that really has one.
func TestCheckLastDiskCountsAMemberThatHasGone(t *testing.T) {
	dead := strings.Replace(poolJSON("DEGRADED", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`),
		`"sdb2":{"name":"sdb2","vdev_type":"disk","path":"/dev/sdb2"`, `"1234567890":{"name":"1234567890","vdev_type":"disk"`, 1)
	if !strings.Contains(dead, `"1234567890"`) {
		t.Fatal("the fixture wasn't changed")
	}
	det, err := ParseDetail([]byte(dead), "zroot")
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckLastDisk(det); err != nil {
		t.Errorf("a mirror with one member gone and no path: %v", err)
	}
}

// A read of the boot partitions mounts every one and hashes its files, under the lock updates
// take. Reads that arrive while one runs share it, and a status read uses the last reading and says how old
// it is. The controls: a forced read after they finish is a new one, and the first status read reads.
func TestBootPartitionReadsAreSharedAndStatusUsesTheLast(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p, _ := newPool(t, z)
	p.o.FWPlatform = "/x/fw-platform"
	var mu sync.Mutex
	calls := 0
	release := make(chan struct{})
	base := p.d.o.Exec
	p.d.o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "/x/fw-platform" && len(args) > 0 && args[0] == "retire-pending" {
			return nil, nil
		}
		if name == "/x/fw-platform" {
			mu.Lock()
			calls++
			mu.Unlock()
			<-release
			return []byte(`[{"disk":"/dev/sda","in-step":true,"entry":true}]`), nil
		}
		return base(ctx, name, args...)
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.esp(context.Background(), true); err != nil {
				t.Error(err)
			}
		}()
	}
	// Let every reader arrive behind the first before it finishes.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := calls
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if calls != 1 {
		t.Fatalf("five readers at once ran fw-platform %d times", calls)
	}
	if got := p.espChecked(); got == "" {
		t.Error("the reading's time isn't kept")
	}
	// A status read uses the reading it has.
	if _, err := p.Status(context.Background(), schema.EffRow{}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("a status read read the boot partitions again (%d runs)", calls)
	}
	// Control: a forced read is a new one.
	if _, err := p.esp(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Errorf("the control, a forced read: %d runs", calls)
	}
}

// A-2373: wipe needs force, is recorded in the audit log before anything runs (and is not done if it can't be
// recorded), names the partition to fw-platform, and fw-platform's own refusal comes back. Deny: no force, no
// fw-platform, a failed audit. Control: with force it runs once with exactly partition-wipe <partition> force.
func TestWipeNeedsForceAndIsAudited(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p, _ := newPool(t, z)
	var calls [][]string
	var failWith error
	p.d.o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "fw-platform" {
			calls = append(calls, args)
			if failWith != nil {
				return []byte("/dev/sda2 is a member of the pool, so it isn't wiped"), failWith
			}
			return []byte("cleared"), nil
		}
		return z.exec(ctx, name, args...)
	}
	var audited []string
	auditErr := error(nil)
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Audit: func(event, path, detail string) error {
		audited = append(audited, event+" "+detail)
		return auditErr
	}})
	run := func(args map[string]any) error {
		_, err := p.Action(ctx, "", "wipe", nil, "", args)
		return err
	}
	if err := run(map[string]any{"partition": "serial:AAA:3"}); err == nil {
		t.Error("wipe with no fw-platform")
	}
	p.o.FWPlatform = "fw-platform"
	var pr *schema.Problem
	if err := run(map[string]any{"partition": "serial:AAA:3"}); !errors.As(err, &pr) || pr.Code != "E-DISK-8" {
		t.Errorf("wipe with no force: %v", err)
	}
	if err := run(map[string]any{"partition": "serial:AAA:3", "force": false}); !errors.As(err, &pr) || pr.Code != "E-DISK-8" {
		t.Errorf("wipe with force=no: %v", err)
	}
	if len(calls) != 0 || len(audited) != 0 {
		t.Fatalf("a refused wipe ran fw-platform %d times and audited %d", len(calls), len(audited))
	}
	auditErr = errors.New("audit log full")
	if err := run(map[string]any{"partition": "serial:AAA:3", "force": true}); err == nil || len(calls) != 0 {
		t.Errorf("a wipe that could not be recorded ran: %v, %d calls", err, len(calls))
	}
	auditErr = nil
	audited = nil
	failWith = errors.New("exit 1")
	if err := run(map[string]any{"partition": "/dev/sda2", "force": true}); err == nil || !strings.Contains(err.Error(), "member of the pool") {
		t.Errorf("fw-platform's refusal: %v", err)
	}
	failWith = nil
	calls = nil
	audited = nil
	if err := run(map[string]any{"partition": "serial:AAA:3", "force": true}); err != nil {
		t.Fatalf("control: %v", err)
	}
	if len(calls) != 1 || strings.Join(calls[0], " ") != "partition-wipe serial:AAA:3 force" {
		t.Errorf("fw-platform was run as %v", calls)
	}
	if len(audited) != 1 || !strings.HasPrefix(audited[0], "disk.wipe ") || !strings.Contains(audited[0], "serial:AAA:3") {
		t.Errorf("audit: %v", audited)
	}
}

// A replaced disk's boot files go when the resilver has ended: each boot partition reading first asks
// fw-platform to retire what is pending, and a failure of that is said, not dropped (A-3486).
func TestBootPartitionReadRetiresAReplacedDiskFirst(t *testing.T) {
	z := &zfake{status: poolJSON("ONLINE", "SCRUB", "FINISHED", 0, 0, `"error_count":0,`)}
	p, _ := newPool(t, z)
	p.o.FWPlatform = "/x/fw-platform"
	var order []string
	fail := false
	base := p.d.o.Exec
	p.d.o.Exec = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name != "/x/fw-platform" {
			return base(ctx, name, args...)
		}
		order = append(order, args[0])
		if args[0] == "retire-pending" && fail {
			return []byte("the boot partition could not be mounted"), errors.New("exit status 1")
		}
		return []byte(`[{"disk":"/dev/sda","in-step":true,"entry":true}]`), nil
	}
	if _, err := p.esp(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, " ") != "retire-pending esp-status" {
		t.Errorf("order %v", order)
	}
	fail, order = true, nil
	if _, err := p.esp(context.Background(), true); err == nil || !strings.Contains(err.Error(), "could not be mounted") {
		t.Errorf("a failed retirement was not said: %v", err)
	}
	if strings.Join(order, " ") != "retire-pending" {
		t.Errorf("control: esp-status ran after a failed retirement: %v", order)
	}
}

// A schedule of none (the word that was never, A-3603) never makes a scrub overdue, however old the last
// one is. The control is a monthly schedule with the same last scrub, which is overdue, so the test reads
// the old scrub as old.
func TestScrubOverdueNeverForNone(t *testing.T) {
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	old := Scan{Function: "SCRUB", State: "FINISHED", End: now.Add(-400 * 24 * time.Hour).Unix()}
	if _, ok := ScrubOverdue("zroot", "first-sat 03:00", old, now); !ok {
		t.Fatal("the control: a monthly schedule and a scrub from 400 days ago is not overdue")
	}
	if a, ok := ScrubOverdue("zroot", "none", old, now); ok {
		t.Errorf("a schedule of none raised %+v", a)
	}
}

package disk

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/platform"
)

// The testdata's qemu-*.json are smartctl 7.5's own output, recorded from VM 906's emulated NVMe,
// SATA and SCSI disks (test/lab/README.md). Readings that need a failing drive are those same
// files with a value changed, as no failing drive was to hand: each change says which.

func fixture(t *testing.T, name string) map[string]any {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func parse(t *testing.T, m map[string]any) Reading {
	t.Helper()
	data, _ := json.Marshal(m)
	r, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func set(m map[string]any, path string, v any) {
	keys := strings.Split(path, ".")
	for _, k := range keys[:len(keys)-1] {
		m = m[k].(map[string]any)
	}
	m[keys[len(keys)-1]] = v
}

func TestParseRecordedReadings(t *testing.T) {
	n := parse(t, fixture(t, "qemu-nvme.json"))
	if n.Serial != "FW906NVME0" || n.Type != "nvme" || !n.SMART || n.Health != "passed" || n.Temperature != 50 || n.DriveWarn != 70 ||
		n.CriticalWarning != 0 || n.Wear != 0 || n.Rotation != -1 {
		t.Errorf("NVMe: %+v", n)
	}
	if n.TempWarn(0) != 70 || n.TempWarn(55) != 55 {
		t.Errorf("NVMe threshold: auto %d, set %d", n.TempWarn(0), n.TempWarn(55))
	}
	a := parse(t, fixture(t, "qemu-sat.json"))
	if a.Serial != "FW906SATA0" || a.Type != "sat" || !a.SMART || a.Health != "passed" || a.Temperature != 31 || len(a.Attributes) == 0 || a.CriticalWarning != -1 {
		t.Errorf("SATA: %+v", a)
	}
	s := parse(t, fixture(t, "qemu-scsi.json"))
	if s.SMART || s.Type != "scsi" {
		t.Errorf("a virtual SCSI disk has no SMART: %+v", s)
	}
	// None of the three raises an alarm as recorded.
	sub := withReadings(n, a, s)
	if al := sub.Alerts(context.Background(), defaults()); len(al) != 0 {
		t.Errorf("alarms with healthy disks: %+v", al)
	}
}

func defaults() Settings {
	return Settings{SMART: true, Interval: time.Hour, Short: "sun 03:00", Long: "first-sun 04:00", AvoidScrub: true, Wear: 80, Disks: map[string]Override{}}
}

func withReadings(rs ...Reading) *Subsystem {
	s := New(Options{Dir: os.TempDir() + "/fw-disk-test-none", Zpool: "/nonexistent/zpool", Exec: func(context.Context, string, ...string) ([]byte, error) {
		return []byte(`{"pools":{}}`), nil
	}})
	for _, r := range rs {
		s.readings[r.Serial] = r
		s.baselines[r.Serial] = Baseline{ErrorLog: r.ErrorLog, CRC: r.CRC}
	}
	return s
}

func alertKinds(s *Subsystem, set Settings) []string {
	var out []string
	for _, a := range s.Alerts(context.Background(), set) {
		out = append(out, a.Kind)
	}
	return out
}

func TestNVMeWarnings(t *testing.T) {
	m := fixture(t, "qemu-nvme.json")
	// Changed: critical warning bits 0 and 2, spare 5 under a threshold of 10, 85% used, 72 C.
	set(m, "nvme_smart_health_information_log.critical_warning", 5)
	set(m, "nvme_smart_health_information_log.available_spare", 5)
	set(m, "nvme_smart_health_information_log.available_spare_threshold", 10)
	set(m, "nvme_smart_health_information_log.percentage_used", 85)
	set(m, "nvme_smart_health_information_log.media_errors", 2)
	set(m, "temperature.current", 72)
	r := parse(t, m)
	if got := strings.Join(CriticalNames(r.CriticalWarning), ", "); got != "spare below threshold, reliability degraded" {
		t.Errorf("bits named %q", got)
	}
	s := withReadings(r)
	got := alertKinds(s, defaults())
	for _, k := range []string{"disk-nvme-warning:FW906NVME0", "disk-spare-low:FW906NVME0", "disk-wear:FW906NVME0", "disk-temperature:FW906NVME0", "disk-sectors:FW906NVME0"} {
		if !slices.Contains(got, k) {
			t.Errorf("no %s in %v", k, got)
		}
	}
	// The near misses: 79% against 80, 69 C against the drive's 70, and a disk's own thresholds.
	set(m, "nvme_smart_health_information_log.percentage_used", 79)
	set(m, "temperature.current", 69)
	s = withReadings(parse(t, m))
	got = alertKinds(s, defaults())
	if slices.Contains(got, "disk-wear:FW906NVME0") || slices.Contains(got, "disk-temperature:FW906NVME0") {
		t.Errorf("near misses alarmed: %v", got)
	}
	own := defaults()
	own.Disks["FW906NVME0"] = Override{Temp: 60, Wear: 50}
	if got := alertKinds(s, own); !slices.Contains(got, "disk-wear:FW906NVME0") || !slices.Contains(got, "disk-temperature:FW906NVME0") {
		t.Errorf("a disk's own thresholds weren't used: %v", got)
	}
}

func attr(m map[string]any, id int, raw int64) {
	table := m["ata_smart_attributes"].(map[string]any)["table"].([]any)
	for _, a := range table {
		at := a.(map[string]any)
		if int(at["id"].(float64)) == id {
			at["raw"].(map[string]any)["value"] = raw
			return
		}
	}
	m["ata_smart_attributes"].(map[string]any)["table"] = append(table, map[string]any{"id": id, "name": "added", "value": 100, "worst": 100, "thresh": 0, "raw": map[string]any{"value": raw}})
}

func TestATAWarnings(t *testing.T) {
	m := fixture(t, "qemu-sat.json")
	s := withReadings(parse(t, m))
	// Changed: 8 reallocated sectors, UDMA CRC errors and the error log rising after the baseline,
	// the health check failed, and a failed self-test.
	attr(m, 5, 8)
	attr(m, 199, 3)
	m["ata_smart_error_log"] = map[string]any{"summary": map[string]any{"count": 2}}
	set(m, "smart_status.passed", false)
	m["ata_smart_self_test_log"] = map[string]any{"standard": map[string]any{"table": []any{
		map[string]any{"status": map[string]any{"value": 121, "string": "Completed: read failure", "passed": false}}}}}
	r := parse(t, m)
	s.readings[r.Serial] = r
	got := alertKinds(s, defaults())
	for _, k := range []string{"disk-sectors:FW906SATA0", "disk-cable:FW906SATA0", "disk-errors-rising:FW906SATA0", "disk-smart-failed:FW906SATA0", "disk-test-failed:FW906SATA0"} {
		if !slices.Contains(got, k) {
			t.Errorf("no %s in %v", k, got)
		}
	}
	// Acknowledged, the rises stop alarming, and the sectors and failure don't.
	if _, err := s.Action(context.Background(), platform.DevicePath, "acknowledge-errors", nil, "", map[string]any{"disk": "serial:FW906SATA0"}); err != nil {
		t.Fatal(err)
	}
	got = alertKinds(s, defaults())
	if slices.Contains(got, "disk-cable:FW906SATA0") || slices.Contains(got, "disk-errors-rising:FW906SATA0") || !slices.Contains(got, "disk-sectors:FW906SATA0") {
		t.Errorf("after acknowledging: %v", got)
	}
	// With smart off, no disk alarms.
	off := defaults()
	off.SMART = false
	if got := alertKinds(s, off); len(got) != 0 {
		t.Errorf("smart=no: %v", got)
	}
}

func TestPoolsAndEvents(t *testing.T) {
	data, err := os.ReadFile("testdata/zpool-status.json")
	if err != nil {
		t.Fatal(err)
	}
	ps := ParsePools(data)
	if len(ps) != 1 || ps[0].Name != "fwtry" || ps[0].State != "ONLINE" || len(ps[0].Errors) != 1 || ps[0].Errors[0] != "/tmp/zt/a: read 0, write 0, checksum 599" {
		t.Errorf("pools: %+v", ps)
	}
	f, err := os.Open("testdata/zpool-event-checksum.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var evs []Event
	ParseEvents(f, func(e Event) { evs = append(evs, e) })
	if len(evs) != 1 || evs[0].Class != "ereport.fs.zfs.checksum" || evs[0].Pool != "fwtry" || evs[0].Device != "/tmp/zt/a" || !strings.HasPrefix(evs[0].Time, "Nov 6 2026") {
		t.Errorf("events: %+v", evs)
	}
}

// zpool events -f replays the kernel's whole buffer first: on the lab VM, 69 old sysevents logged
// at WARN on every start. Replayed bookkeeping is debug, new bookkeeping info, a fault a warning
// whenever it happened (the control), and a rerun of the command skips what was passed on.
func TestEventFilter(t *testing.T) {
	start := time.Date(2026, 11, 8, 3, 12, 0, 0, time.Local)
	at := func(d time.Duration) string { return start.Add(d).Format(eventTime) }
	f := &EventFilter{Start: start}
	f.NewRun()
	check := func(e Event, want slog.Level, wantReplayed, wantOK bool) {
		t.Helper()
		l, r, ok := f.Admit(e)
		if ok != wantOK || (ok && (l != want || r != wantReplayed)) {
			t.Errorf("%s at %s: level %v replayed %v ok %v, want %v %v %v", e.Class, e.Time, l, r, ok, want, wantReplayed, wantOK)
		}
	}
	old := Event{Time: at(-5 * time.Minute), Class: "sysevent.fs.zfs.history_event", Pool: "zroot"}
	check(old, slog.LevelDebug, true, true)
	check(old, slog.LevelDebug, true, true) // the same time twice in one run is two events
	check(Event{Time: at(-4 * time.Minute), Class: "ereport.fs.zfs.checksum", Pool: "zroot"}, slog.LevelWarn, true, true)
	check(Event{Time: at(time.Minute), Class: "sysevent.fs.zfs.history_event", Pool: "zroot"}, slog.LevelInfo, false, true)
	check(Event{Time: at(2 * time.Minute), Class: "ereport.fs.zfs.io", Pool: "zroot"}, slog.LevelWarn, false, true)
	// The command exits and runs again: it replays all of the above, which is skipped, and goes on.
	f.NewRun()
	check(old, 0, false, false)
	check(Event{Time: at(2 * time.Minute), Class: "ereport.fs.zfs.io", Pool: "zroot"}, 0, false, false)
	check(Event{Time: at(3 * time.Minute), Class: "ereport.fs.zfs.io", Pool: "zroot"}, slog.LevelWarn, false, true)
	// A time it can't read is passed on, never dropped.
	check(Event{Time: "garbled", Class: "ereport.fs.zfs.io"}, slog.LevelWarn, false, true)
}

func TestSchedules(t *testing.T) {
	loc := time.FixedZone("test", 2*3600)
	at := time.Date(2026, 11, 6, 10, 0, 0, 0, loc) // a Friday
	for _, c := range []struct{ sched, want string }{
		{"daily 09:30", "2026-11-07 09:30"}, {"daily 10:30", "2026-11-06 10:30"}, {"sun 03:00", "2026-11-08 03:00"},
		{"fri 10:00", "2026-11-13 10:00"}, {"first-sun 04:00", "2026-12-06 04:00"}, {"first-fri 11:00", "2026-11-06 11:00"},
	} {
		if got := platform.Next(c.sched, at).Format("2006-01-02 15:04"); got != c.want {
			t.Errorf("%s after %s: %s, want %s", c.sched, at, got, c.want)
		}
	}
	if !platform.Next("none", at).IsZero() {
		t.Error("none has a next time")
	}
}

// A per-disk row that sets only some fields keeps the box-wide thresholds for the rest.
func TestPerDiskRowKeepsBoxThresholds(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	put := func(b *schema.Builder, path, id string, f map[string]any) {
		row := schema.NewRow(id, "")
		for k, v := range f {
			val, err := reg.Object(path).Field(k).Type.Normalize(v)
			if err != nil {
				t.Fatalf("%s %s: %v", path, k, err)
			}
			row = row.With(k, val)
		}
		b.Put(path, row)
	}
	b := schema.EmptyConfig().Edit()
	put(b, platform.HealthPath, schema.SingletonID, map[string]any{"wear-warn": 60, "temperature-warn": 55})
	put(b, platform.SmartPath, "01J00000000000000000000001", map[string]any{"disk": "serial:ONLYERC", "error-recovery-time": "70,70"})
	put(b, platform.SmartPath, "01J00000000000000000000002", map[string]any{"disk": "serial:OWN", "wear-warn": 90, "temperature-warn": "auto"})
	put(b, platform.SmartPath, "01J00000000000000000000003", map[string]any{"disk": "serial:WEARONLY", "wear-warn": 70})
	d, err := New(Options{Dir: t.TempDir()}).Desired(&schema.Effective{Registry: reg, Config: b.Done()})
	if err != nil {
		t.Fatal(err)
	}
	disks := d.(Settings).Disks
	if o := disks["ONLYERC"]; o.Wear != 60 || o.Temp != 55 || o.ERC != "70,70" {
		t.Errorf("a row with only error-recovery-time: %+v, want wear 60, temp 55 from the box", o)
	}
	if o := disks["OWN"]; o.Wear != 90 || o.Temp != 0 { // control: what the row sets wins, auto included
		t.Errorf("a row that sets both: %+v, want wear 90, temp auto", o)
	}
	if o := disks["WEARONLY"]; o.Wear != 70 || o.Temp != 55 {
		t.Errorf("a row with only wear-warn: %+v, want wear 70, temp 55", o)
	}
}

// Smart-test runs smartctl for short, long and abort and refuses anything else, without
// running smartctl with an empty test name. The controls: the three real ones run.
func TestSmartTestTypes(t *testing.T) {
	r := parse(t, fixture(t, "qemu-sat.json"))
	var calls [][]string
	s := withReadings(r)
	s.o.Exec = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		calls = append(calls, args)
		return []byte("ok\n"), nil
	}
	do := func(typ string) error {
		_, err := s.Action(context.Background(), platform.DevicePath, "smart-test", nil, "", map[string]any{"disk": "serial:" + r.Serial, "type": typ})
		return err
	}
	for typ, want := range map[string]string{"short": "-t short", "long": "-t long", "abort": "-X"} {
		calls = nil
		if err := do(typ); err != nil || len(calls) != 1 || !strings.Contains(strings.Join(calls[0], " "), want) {
			t.Fatalf("control %s: %v, %v", typ, err, calls)
		}
	}
	calls = nil
	if err := do("bogus"); err == nil || len(calls) != 0 {
		t.Fatalf("an unknown type: %v, ran %v", err, calls)
	}
}

// A degraded mirror's alarm names the disk that is out (found in the lab said only "zroot is DEGRADED"):
// a leaf device not online is listed with its state, the mirror and the pool around it are not listed again,
// and a healthy pool lists nothing (the control).
func TestDegradedPoolNamesTheDeviceThatIsOut(t *testing.T) {
	degraded := []byte(`{"pools":{"zroot":{"state":"DEGRADED","vdevs":{"zroot":{"name":"zroot","state":"DEGRADED","vdevs":{
		"mirror-0":{"name":"mirror-0","state":"DEGRADED","vdevs":{
			"sda2":{"name":"sda2","state":"ONLINE","read_errors":"0","write_errors":"0","checksum_errors":"0"},
			"sdb2":{"name":"sdb2","state":"OFFLINE","read_errors":"0","write_errors":"0","checksum_errors":"0"}}}}}}}}}`)
	ps := ParsePools(degraded)
	if len(ps) != 1 || len(ps[0].Down) != 1 || ps[0].Down[0] != "sdb2 is OFFLINE" {
		t.Fatalf("down: %+v", ps)
	}
	healthy := bytes.ReplaceAll(bytes.ReplaceAll(degraded, []byte("OFFLINE"), []byte("ONLINE")), []byte("DEGRADED"), []byte("ONLINE"))
	if ps := ParsePools(healthy); len(ps) != 1 || len(ps[0].Down) != 0 {
		t.Errorf("control: a healthy pool lists %+v", ps)
	}
}

// smart=no turns off SMART's alarms and self-tests, not the reading of the drives' identity: the pool
// actions name drives by serial. Run reads the drives either way (A-3720); the control is smart=yes, which
// reads the same drives and does run the due self-test.
func TestRunReadsIdentityWhateverSmartSays(t *testing.T) {
	sat, err := os.ReadFile("testdata/qemu-sat.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, smartOn := range []bool{false, true} {
		var mu sync.Mutex
		var tests int
		exec := func(_ context.Context, _ string, args ...string) ([]byte, error) {
			mu.Lock()
			defer mu.Unlock()
			switch {
			case args[0] == "--scan-open":
				return []byte(`{"devices":[{"name":"/dev/sda","type":"sat"}]}`), nil
			case slices.Contains(args, "-t"):
				tests++
				return []byte("started"), nil
			}
			return sat, nil
		}
		now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.Local)
		s := New(Options{Dir: t.TempDir(), Zpool: "/nonexistent/zpool", Exec: exec, Now: func() time.Time { return now }})
		st := defaults()
		st.SMART = smartOn
		st.Short, st.Long = "daily 03:00", "none"
		s.mu.Lock()
		s.settings, s.applied, s.lastCheck = st, true, now.Add(-48*time.Hour)
		s.mu.Unlock()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { s.Run(ctx, nil); close(done) }()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			s.mu.Lock()
			n, last := len(s.readings), s.lastCheck
			s.mu.Unlock()
			if n > 0 && (!smartOn || !last.Equal(now.Add(-48*time.Hour))) {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		<-done
		s.mu.Lock()
		r, ok := s.readings["FW906SATA0"]
		s.mu.Unlock()
		if !ok || r.Serial != "FW906SATA0" || r.Model == "" {
			t.Errorf("smart=%v: the drive's identity was not read: %+v", smartOn, r)
		}
		mu.Lock()
		got := tests
		mu.Unlock()
		if smartOn && got == 0 {
			t.Error("control: smart=yes did not start the due self-test")
		}
		if !smartOn && got != 0 {
			t.Errorf("smart=no started %d self-tests", got)
		}
		if !smartOn {
			for _, k := range alertKinds(s, st) {
				if strings.HasPrefix(k, "disk-smart") || strings.HasPrefix(k, "disk-missing") {
					t.Errorf("smart=no raised %v", k)
				}
			}
		}
	}
}

// A self-test started by hand ends minutes later; the reading that says it is running must not stand for the
// whole interval after it is over (A-3880). While any drive is in a test the next reading is a minute away; the
// control is the same interval with no test running.
func TestReadGapWhileATestRuns(t *testing.T) {
	s := New(Options{Dir: t.TempDir(), Zpool: "/nonexistent/zpool"})
	s.mu.Lock()
	s.readings = map[string]Reading{"A": {Serial: "A"}}
	s.mu.Unlock()
	if g := s.readGap(time.Hour); g != time.Hour {
		t.Errorf("control: no test running, the gap is %v, want the interval", g)
	}
	s.mu.Lock()
	s.readings["B"] = Reading{Serial: "B", TestInProgress: "Self-test routine in progress, 60% left"}
	s.mu.Unlock()
	if g := s.readGap(time.Hour); g != time.Minute {
		t.Errorf("a test is running, the gap is %v, want a minute", g)
	}
	if g := s.readGap(30 * time.Second); g != 30*time.Second {
		t.Errorf("an interval under a minute is kept, got %v", g)
	}
}

// A disk whose SMART could not be read has no temperature, hours, sector counts or error count in its row,
// where it had 0 for each. The control is the same drive read whole, which has them.
func TestADiskWithNoSMARTHasNoSMARTFigures(t *testing.T) {
	m := fixture(t, "qemu-sat.json")
	r := parse(t, m)
	s := withReadings(r)
	figures := []string{"temperature", "power-on-hours", "power-cycles", "reallocated", "pending", "uncorrectable", "udma-crc-errors", "error-log-count"}
	rows, err := s.View(context.Background(), platform.DevicePath, nil)
	if err != nil || len(rows) == 0 {
		t.Fatalf("no rows: %v", err)
	}
	if !r.SMART {
		t.Skip("the fixture drive has no SMART")
	}
	for _, f := range figures {
		if _, has := rows[0][f]; !has {
			t.Errorf("the control row has no %s", f)
		}
	}
	r.SMART = false
	s.readings[r.Serial] = r
	rows, err = s.View(context.Background(), platform.DevicePath, nil)
	if err != nil || len(rows) == 0 {
		t.Fatalf("no rows: %v", err)
	}
	for _, f := range figures {
		if v, has := rows[0][f]; has {
			t.Errorf("a disk with no SMART says %s is %v", f, v)
		}
	}
}

// exitStatus is an error with an exit code, as *exec.ExitError has.
type exitStatus int

func (e exitStatus) Error() string { return fmt.Sprintf("exit status %d", int(e)) }
func (e exitStatus) ExitCode() int { return int(e) }

// A-4058: smart-test answered as done when smartctl failed and printed anything, so a caller that
// read the status took a refused test for one that started. Now an exit status with bit 0, 1 or 2 is an error
// carrying smartctl's last line, for each of short, long and abort. Controls: status 0 is a result, a status
// that carries only the drive's own health bits (a bad error log) is a test that started, and a long test
// that did not start is not recorded as running.
func TestSmartTestRefusedByTheDriveIsAnError(t *testing.T) {
	r := parse(t, fixture(t, "qemu-sat.json"))
	refused := []byte("Self-tests are not supported\nSMART command failed\n")
	var code int
	s := withReadings(r)
	s.o.Exec = func(_ context.Context, _ string, args ...string) ([]byte, error) {
		if code == 0 {
			return []byte("Sending command: Test has begun\n"), nil
		}
		return refused, exitStatus(code)
	}
	do := func(typ string) (map[string]any, error) {
		return s.Action(context.Background(), platform.DevicePath, "smart-test", nil, "", map[string]any{"disk": "serial:" + r.Serial, "type": typ})
	}
	for _, typ := range []string{"short", "long", "abort"} {
		for _, c := range []int{1, 2, 4, 6, 12} {
			code = c
			res, err := do(typ)
			if err == nil || res != nil || !strings.Contains(err.Error(), "SMART command failed") {
				t.Errorf("%s, exit status %d: answered %v, %v", typ, c, res, err)
			}
		}
		code = 0 // control
		if res, err := do(typ); err != nil || !strings.Contains(fmt.Sprint(res["result"]), "Test has begun") {
			t.Errorf("control %s: %v %v", typ, res, err)
		}
		code = 8 // the drive's own health bit, not a failed command
		if res, err := do(typ); err != nil || res["result"] == nil {
			t.Errorf("control %s with only a health bit: %v %v", typ, res, err)
		}
	}
	// A long test the drive refused is not remembered as running.
	delete(s.longStarted, r.Serial)
	code = 4
	do("long")
	if _, ok := s.longStarted[r.Serial]; ok {
		t.Error("a long test the drive refused was recorded as started")
	}
	code = 0
	do("long")
	if _, ok := s.longStarted[r.Serial]; !ok {
		t.Error("control: a long test that started is not recorded")
	}
}

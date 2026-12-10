package disk_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/disk"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/platform"
	"flintwall.org/flintwall/internal/testbox"
)

// The disk code used to fail open: a `zpool status` that failed cleared every pool alarm, a
// `smartctl --scan-open` that failed raised nothing, and a disk that dropped off the bus took its
// alarms with it. These tests run the real subsystem under the real engine with scripted programs, and
// each has a positive control: the same alarm clears when the backend answers and the fault is gone.

// smartOn is the disk subsystem with SMART on, as a committed config would have it.
type smartOn struct{ *disk.Subsystem }

func (smartOn) Desired(*schema.Effective) (recon.State, error) {
	return disk.Settings{SMART: true, Interval: time.Hour, Wear: 80, Disks: map[string]disk.Override{}}, nil
}

// backend is a scripted zpool and smartctl.
type backend struct {
	mu       sync.Mutex
	zpool    string // the answer, or "" for an exit status 1
	scan     string // the smartctl --scan-open answer, or "" for an exit status 1
	readings map[string]string
}

func (b *backend) set(f func()) { b.mu.Lock(); defer b.mu.Unlock(); f() }

func (b *backend) exec(_ context.Context, name string, args ...string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	fail := errors.New("exit status 1")
	if strings.HasSuffix(name, "zpool") {
		if b.zpool == "" {
			return nil, fail
		}
		return []byte(b.zpool), nil
	}
	if len(args) > 0 && args[0] == "--scan-open" {
		if b.scan == "" {
			return nil, fail
		}
		return []byte(b.scan), nil
	}
	dev := args[len(args)-1]
	if r, ok := b.readings[dev]; ok {
		return []byte(r), nil
	}
	return nil, fail
}

const (
	poolDegraded = `{"pools":{"zroot":{"name":"zroot","state":"DEGRADED","vdevs":{}}}}`
	poolOnline   = `{"pools":{"zroot":{"name":"zroot","state":"ONLINE","vdevs":{}}}}`
)

// satReading is the recorded SATA disk, with its health check failed when failed is set.
func satReading(t *testing.T, failed bool) string {
	t.Helper()
	data, err := os.ReadFile("testdata/qemu-sat.json")
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	m["smart_status"].(map[string]any)["passed"] = !failed
	out, _ := json.Marshal(m)
	return string(out)
}

func scanOf(devs ...string) string {
	type d struct {
		Name string `json:"name"`
		Type string `json:"type"`
	}
	var l []d
	for _, n := range devs {
		l = append(l, d{n, "sat"})
	}
	out, _ := json.Marshal(map[string]any{"devices": l})
	return string(out)
}

func newBox(t *testing.T, b *backend) (*testbox.Box, *disk.Subsystem) {
	t.Helper()
	sub := disk.New(disk.Options{Dir: t.TempDir(), Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: b.exec, Now: time.Now})
	box := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{smartOn{sub}}})
	return box, sub
}

func pass(t *testing.T, box *testbox.Box) {
	t.Helper()
	if _, err := box.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
}

func alarmOf(e *commit.Engine, kind string) (commit.Alarm, bool) {
	for _, a := range e.Alarms() {
		if a.Kind == kind {
			return a, true
		}
	}
	return commit.Alarm{}, false
}

// T-HEALTH-4.
func TestFailingZpoolKeepsThePoolAlarms(t *testing.T) {
	b := &backend{zpool: poolDegraded, scan: scanOf()}
	box, _ := newBox(t, b)
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-pool:zroot"); !ok {
		t.Fatalf("a degraded pool raised nothing: %v", box.Engine.Alarms())
	}
	// zpool stops answering. The pool did not get better.
	b.set(func() { b.zpool = "" })
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-pool:zroot"); !ok {
		t.Errorf("zpool failed and the pool alarm cleared: %v", box.Engine.Alarms())
	}
	if _, ok := alarmOf(box.Engine, "disk-zpool-unreadable"); !ok {
		t.Errorf("zpool failed and nothing said so: %v", box.Engine.Alarms())
	}
	// Control: it answers healthy, and both clear.
	b.set(func() { b.zpool = poolOnline })
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("a healthy answer left alarms: %v", box.Engine.Alarms())
	}
}

// A zpool that never answered, on a box that never had a pool alarm, is still not a healthy pool.
func TestFailingZpoolWithNoEarlierAlarmRaisesUnreadable(t *testing.T) {
	b := &backend{zpool: "", scan: scanOf()}
	box, _ := newBox(t, b)
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-zpool-unreadable"); !ok {
		t.Errorf("no alarm for a zpool that fails: %v", box.Engine.Alarms())
	}
	// An answer that is not JSON is the same fault.
	b.set(func() { b.zpool = "no pools available" })
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-zpool-unreadable"); !ok {
		t.Errorf("no alarm for an answer that can't be read: %v", box.Engine.Alarms())
	}
	b.set(func() { b.zpool = poolOnline })
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-zpool-unreadable"); ok {
		t.Error("control: a healthy answer left the alarm")
	}
}

func TestFailingSmartScanRaisesAndKeeps(t *testing.T) {
	b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, true)}}
	box, sub := newBox(t, b)
	sub.ReadNow(context.Background())
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0"); !ok {
		t.Fatalf("a failed disk raised nothing: %v", box.Engine.Alarms())
	}
	// The scan fails: nothing was read, so nothing is known to have changed.
	b.set(func() { b.scan = "" })
	sub.ReadNow(context.Background())
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-smart-unreadable"); !ok {
		t.Errorf("the scan failed and nothing said so: %v", box.Engine.Alarms())
	}
	if _, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0"); !ok {
		t.Errorf("the scan failed and the disk's alarm went: %v", box.Engine.Alarms())
	}
	// Control: the scan works again and the disk is fine: both clear.
	b.set(func() { b.scan = scanOf("/dev/sda"); b.readings["/dev/sda"] = satReading(t, false) })
	sub.ReadNow(context.Background())
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("a good scan left alarms: %v", box.Engine.Alarms())
	}
}

func TestFailingScanWithNoEarlierAlarm(t *testing.T) {
	b := &backend{zpool: poolOnline, scan: ""}
	box, sub := newBox(t, b)
	sub.ReadNow(context.Background())
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-smart-unreadable"); !ok {
		t.Errorf("a failing scan raised nothing: %v", box.Engine.Alarms())
	}
	// Control: a scan that works and finds no disk is not a fault.
	b.set(func() { b.scan = scanOf() })
	sub.ReadNow(context.Background())
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("an empty scan raised %v", box.Engine.Alarms())
	}
}

func TestOneDiskUnreadableKeepsItsAlarms(t *testing.T) {
	b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, true)}}
	box, sub := newBox(t, b)
	sub.ReadNow(context.Background())
	pass(t, box)
	b.set(func() { b.readings["/dev/sda"] = "not json" })
	sub.ReadNow(context.Background())
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0"); !ok {
		t.Errorf("one failed reading cleared the disk's alarm: %v", box.Engine.Alarms())
	}
	if _, ok := alarmOf(box.Engine, "disk-smart-unreadable"); !ok {
		t.Errorf("one failed reading said nothing: %v", box.Engine.Alarms())
	}
}

func TestDiskThatLeavesTheBusKeepsItsAlarms(t *testing.T) {
	b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, true)}}
	box, sub := newBox(t, b)
	sub.ReadNow(context.Background())
	pass(t, box)
	// The scan works and the disk is not in it.
	b.set(func() { b.scan = scanOf() })
	sub.ReadNow(context.Background())
	pass(t, box)
	a, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0")
	if !ok {
		t.Fatalf("the disk left the bus and took its alarm: %v", box.Engine.Alarms())
	}
	if a.NotReadSince.IsZero() {
		t.Errorf("the kept alarm doesn't say it is old: %+v", a)
	}
	// Control: it comes back healthy and the alarm goes.
	b.set(func() { b.scan = scanOf("/dev/sda"); b.readings["/dev/sda"] = satReading(t, false) })
	sub.ReadNow(context.Background())
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("a returned healthy disk left alarms: %v", box.Engine.Alarms())
	}
}

// A disk that left with nothing wrong with it leaves nothing behind.
func TestHealthyDiskThatLeavesRaisesNothing(t *testing.T) {
	b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, false)}}
	box, sub := newBox(t, b)
	sub.ReadNow(context.Background())
	b.set(func() { b.scan = scanOf() })
	sub.ReadNow(context.Background())
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("a healthy disk that left raised %v", box.Engine.Alarms())
	}
}

// A hung zpool or smartctl is cut at its limit, and says so.
func TestHungProgramsAreCutAndSaid(t *testing.T) {
	hang := func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	sub := disk.New(disk.Options{Dir: t.TempDir(), Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: hang, Now: time.Now,
		ZpoolTimeout: 50 * time.Millisecond, SmartTimeout: 50 * time.Millisecond})
	t0 := time.Now()
	sub.ReadNow(context.Background())
	al := sub.Alerts(context.Background(), disk.Settings{SMART: true, Disks: map[string]disk.Override{}})
	if d := time.Since(t0); d > 5*time.Second {
		t.Fatalf("hung programs held the pass for %v", d)
	}
	kinds := map[string]bool{}
	for _, a := range al {
		kinds[a.Kind] = true
	}
	for _, k := range []string{"disk-busy", "disk-zpool-unreadable", "disk-smart-unreadable"} {
		if !kinds[k] {
			t.Errorf("no %s from hung programs: %v", k, al)
		}
	}
	// Control: programs that answer fast raise none of them.
	b := &backend{zpool: poolOnline, scan: scanOf()}
	ok := disk.New(disk.Options{Dir: t.TempDir(), Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: b.exec, Now: time.Now,
		ZpoolTimeout: 50 * time.Millisecond, SmartTimeout: 50 * time.Millisecond})
	ok.ReadNow(context.Background())
	if al := ok.Alerts(context.Background(), disk.Settings{SMART: true, Disks: map[string]disk.Override{}}); len(al) != 0 {
		t.Errorf("control: %v", al)
	}
}

func newBoxIn(t *testing.T, b *backend, dir string) (*testbox.Box, *disk.Subsystem) {
	t.Helper()
	sub := disk.New(disk.Options{Dir: dir, Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: b.exec, Now: time.Now})
	box := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{smartOn{sub}}})
	return box, sub
}

// restartDisk is a restart of the core: a new disk subsystem on the same state directory, the box's own
// alarms (kept in its alarm file) as they were.
func restartDisk(t *testing.T, box *testbox.Box, b *backend, dir string) *disk.Subsystem {
	t.Helper()
	sub := disk.New(disk.Options{Dir: dir, Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: b.exec, Now: time.Now})
	box.With.Subsystems = []recon.Subsystem{smartOn{sub}}
	box.Restart()
	return sub
}

// SYSALARM-1: a drive that left the bus keeps its alarms across a restart of the core, from the reading
// kept on disk, until it comes back or is forgotten. Control: the same restart with the drive back and
// healthy clears them, and a drive that left healthy leaves nothing to keep.
func TestLostDriveKeepsItsAlarmsAcrossARestart(t *testing.T) {
	dir := t.TempDir()
	b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, true)}}
	box, sub := newBoxIn(t, b, dir)
	sub.ReadNow(context.Background())
	pass(t, box)
	b.set(func() { b.scan = scanOf() })
	sub.ReadNow(context.Background())
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0"); !ok {
		t.Fatalf("the lost drive's alarm: %v", box.Engine.Alarms())
	}
	// The core restarts with the drive still gone: its alarms stand, marked as not read.
	restartDisk(t, box, b, dir)
	pass(t, box)
	a, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0")
	if !ok {
		t.Fatalf("after a restart with the drive still gone its alarm was cleared: %v", box.Engine.Alarms())
	}
	if a.NotReadSince.IsZero() {
		t.Errorf("the kept alarm doesn't say it is old: %+v", a)
	}
	if _, ok := alarmOf(box.Engine, "disk-missing:FW906SATA0"); !ok {
		t.Errorf("after the restart nothing says the drive is missing: %v", box.Engine.Alarms())
	}
	// Control: the drive comes back healthy, and the alarms go, and so does what was kept.
	b.set(func() { b.scan = scanOf("/dev/sda"); b.readings["/dev/sda"] = satReading(t, false) })
	sub3 := restartDisk(t, box, b, dir)
	sub3.ReadNow(context.Background())
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("the drive came back healthy and left alarms: %v", box.Engine.Alarms())
	}
	if _, err := os.Stat(dir + "/lost.json"); err == nil {
		t.Error("the drive is back and what was kept for it is still there")
	}
	// A drive that left with nothing wrong is kept, with no alarm.
	dir2 := t.TempDir()
	h := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, false)}}
	_, hs := newBoxIn(t, h, dir2)
	hs.ReadNow(context.Background())
	h.set(func() { h.scan = scanOf() })
	hs.ReadNow(context.Background())
	// It is remembered, so its serial still names the dead member after a restart, and raises nothing.
	if _, err := os.Stat(dir2 + "/lost.json"); err != nil {
		t.Error("a healthy drive that left was not kept")
	}
}

// SYSALARM-2: forget drops a missing drive's held reading and its alarms, for good (a restart doesn't
// bring them back). It refuses a drive that is there and one nothing is held for.
func TestForgetEndsAMissingDrivesAlarms(t *testing.T) {
	dir := t.TempDir()
	b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, true)}}
	box, sub := newBoxIn(t, b, dir)
	sub.ReadNow(context.Background())
	pass(t, box)
	forget := func(sub *disk.Subsystem, serial string) (map[string]any, error) {
		return sub.Action(context.Background(), platform.DevicePath, "forget", nil, "admin", map[string]any{"disk": "serial:" + serial})
	}
	if _, err := forget(sub, "FW906SATA0"); err == nil || !strings.Contains(err.Error(), "is there now") {
		t.Fatalf("a drive that is there: %v", err)
	}
	b.set(func() { b.scan = scanOf() })
	sub.ReadNow(context.Background())
	pass(t, box)
	if _, ok := alarmOf(box.Engine, "disk-missing:FW906SATA0"); !ok {
		t.Fatalf("no missing alarm to forget: %v", box.Engine.Alarms())
	}
	if _, err := forget(sub, "NOSUCH"); err == nil || !strings.Contains(err.Error(), "nothing is held") {
		t.Errorf("a drive nothing is held for: %v", err)
	}
	if res, err := forget(sub, "FW906SATA0"); err != nil || res["forgotten"] != "FW906SATA0" {
		t.Fatalf("%v %v", res, err)
	}
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("after forget: %v", box.Engine.Alarms())
	}
	restartDisk(t, box, b, dir)
	pass(t, box)
	if len(box.Engine.Alarms()) != 0 {
		t.Errorf("a restart brought the forgotten drive's alarms back: %v", box.Engine.Alarms())
	}
}

// The ZFS fault agents are started once at boot and nothing starts them again, so their not
// running is an alarm. The control is a process of that name alive under the pid file.
func TestFaultAgentsNotRunningIsAnAlarm(t *testing.T) {
	b := &backend{zpool: poolOnline, scan: scanOf()}
	dir := t.TempDir()
	proc := filepath.Join(dir, "proc")
	pidfile := filepath.Join(dir, "zed.pid")
	if err := os.MkdirAll(filepath.Join(proc, "321"), 0o755); err != nil {
		t.Fatal(err)
	}
	sub := disk.New(disk.Options{Dir: t.TempDir(), Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: b.exec, Now: time.Now,
		ZedPidfile: pidfile, ProcDir: proc})
	has := func() bool {
		for _, a := range sub.Alerts(context.Background(), disk.Settings{}) {
			if a.Kind == "disk-fault-agents" {
				return true
			}
		}
		return false
	}
	if !has() {
		t.Error("no pid file: no alarm")
	}
	os.WriteFile(pidfile, []byte("321\n"), 0o644)
	if !has() {
		t.Error("a pid with no process: no alarm")
	}
	os.WriteFile(filepath.Join(proc, "321", "comm"), []byte("zed\n"), 0o644)
	if has() {
		t.Error("control: zed is running and the alarm stands")
	}
	os.WriteFile(filepath.Join(proc, "321", "comm"), []byte("sh\n"), 0o644)
	if !has() {
		t.Error("a reused pid, another program: no alarm")
	}
	// With no pid file named (a machine with no such daemon), nothing is checked.
	none := disk.New(disk.Options{Dir: t.TempDir(), Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: b.exec, Now: time.Now})
	for _, a := range none.Alerts(context.Background(), disk.Settings{}) {
		if a.Kind == "disk-fault-agents" {
			t.Error("an alarm with no daemon to check")
		}
	}
}

// Two disks reporting one serial were one entry in the readings, so one was missing from the
// list and an action naming the serial went to whichever was read last. Both are kept now, and the
// serial is refused as ambiguous. The control is two disks with their own serials, and an action on
// one of them.
func TestTwoDisksWithOneSerialAreTwoReadings(t *testing.T) {
	same := satReading(t, false)
	other := strings.Replace(same, "FW906SATA0", "FW906SATA1", 1)
	if other == same {
		t.Fatal("the control's serial wasn't changed")
	}
	run := func(second string) (*disk.Subsystem, map[string]any) {
		b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda", "/dev/sdb"), readings: map[string]string{"/dev/sda": same, "/dev/sdb": strings.ReplaceAll(second, "/dev/sda", "/dev/sdb")}}
		sub := disk.New(disk.Options{Dir: t.TempDir(), Zpool: "/x/zpool", Smartctl: "/x/smartctl", Exec: b.exec, Now: time.Now})
		res, err := sub.Action(context.Background(), platform.HealthPath, "read-now", nil, "", nil)
		if err != nil {
			t.Fatal(err)
		}
		return sub, res
	}
	sub, res := run(other)
	if res["disks"] != 2 {
		t.Fatalf("control: two serials, %v readings", res["disks"])
	}
	if _, err := sub.Action(context.Background(), platform.DevicePath, "smart-report", nil, "", map[string]any{"disk": "serial:FW906SATA0"}); err != nil {
		t.Errorf("control: an action on a disk with its own serial: %v", err)
	}
	sub, res = run(same)
	if res["disks"] != 2 {
		t.Fatalf("two disks with one serial: %v readings, want 2", res["disks"])
	}
	_, err := sub.Action(context.Background(), platform.DevicePath, "smart-report", nil, "", map[string]any{"disk": "serial:FW906SATA0"})
	if err == nil || !strings.Contains(err.Error(), "2 disks report the serial") {
		t.Errorf("an action naming the shared serial: %v", err)
	}
}

// A reading whose caller leaves part way marks nothing lost and empties nothing. Control: the
// same reading with a caller that stays, and a drive that is gone from the scan, is not read since.
func TestReadWhoseCallerLeavesKeepsTheReadings(t *testing.T) {
	b := &backend{zpool: poolOnline, scan: scanOf("/dev/sda"), readings: map[string]string{"/dev/sda": satReading(t, true)}}
	box, sub := newBox(t, b)
	sub.ReadNow(context.Background())
	pass(t, box)
	b.set(func() { b.scan = scanOf() })
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	sub.ReadNow(gone)
	pass(t, box)
	a, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0")
	if !ok || !a.NotReadSince.IsZero() {
		t.Errorf("a caller that left made the drive unread: %v %+v", ok, a)
	}
	sub.ReadNow(context.Background())
	pass(t, box)
	if a, ok := alarmOf(box.Engine, "disk-smart-failed:FW906SATA0"); !ok || a.NotReadSince.IsZero() {
		t.Errorf("control, a drive really gone: %v %+v", ok, a)
	}
}

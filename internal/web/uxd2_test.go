package web_test

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/health"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// The browser tour's time zone check (A-4680 to A-4682): the browser tour's time zone field is the product's own
// /system/clock, and its sensors are the product's own health subsystem reading a fixture of a board's sysfs, so the
// page's alarm count and its Ignore this sensor are driven by the real alarms and a real commit, not by anything the
// page makes up. The tour makes the board fault by an action of a stand-in (fan, intrusion), as a fan stopping would.

const tourSensorPath = "/test/tour-sensor"

var tourSensor = schema.Object{
	Path: tourSensorPath, Title: "Tour sensor", Kind: schema.Singleton,
	Help: "The browser tour's stand-in for a board's fan header and chassis switch.",
	Fields: []schema.Field{
		{Name: "comment", Type: schema.String(64), Impact: schema.Live, Group: "General", Help: "Unused."},
	},
	Actions: []schema.Action{{Name: "set", Needs: "write", Scope: schema.ScopeObject, Help: "Sets what the board's fan header and chassis switch read, and reads the sensors now.", Args: []schema.Field{
		{Name: "fan", Type: schema.Int(0, 20000), Required: true, Help: "The fan's RPM."},
		{Name: "intrusion", Type: schema.Bool, Help: "Whether the chassis switch is set."},
	}}},
}

func d2TourObjects() []*schema.Object {
	return []*schema.Object{&system.Clock, &system.HealthSettings, &system.HealthSensor, &system.HealthSensorReading}
}

// sensorStandIn is the health subsystem over a fixture tree, and the action that changes the fixture.
type sensorStandIn struct {
	*health.Subsystem
	dir string
	mu  sync.Mutex
}

func newSensorStandIn(t *testing.T) *sensorStandIn {
	t.Helper()
	dir := t.TempDir()
	s := &sensorStandIn{dir: dir}
	s.write(900, false)
	tree := health.Tree{Hwmon: filepath.Join(dir, "hwmon"), Thermal: filepath.Join(dir, "thermal"), Edac: filepath.Join(dir, "edac"), CPU: filepath.Join(dir, "cpu"),
		MemInfo: filepath.Join(dir, "meminfo"), VmStat: filepath.Join(dir, "vmstat"),
		Readlink: func(string) (string, error) { return "../../../it8786.2608", nil }}
	s.Subsystem = health.New(health.Options{Tree: tree})
	return s
}

// write is a fanless board's super-I/O chip: a fan header with a minimum and no fan, a chassis switch, and a
// temperature input with nothing wired to it.
func (s *sensorStandIn) write(fan int, intrusion bool) {
	d := filepath.Join(s.dir, "hwmon", "hwmon0")
	os.MkdirAll(d, 0o755)
	put := func(n, v string) { os.WriteFile(filepath.Join(d, n), []byte(v+"\n"), 0o644) }
	put("name", "it8786")
	put("fan1_input", itoa(fan))
	put("fan1_min", "300")
	put("temp1_input", "36000")
	put("temp3_input", "-70000")
	if intrusion {
		put("intrusion0_alarm", "1")
	} else {
		put("intrusion0_alarm", "0")
	}
}

func itoa(n int) string { return strconv.Itoa(n) }

func (s *sensorStandIn) ActionPaths() []string { return []string{tourSensorPath} }

func (s *sensorStandIn) Action(ctx context.Context, path, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if path != tourSensorPath || name != "set" {
		return nil, recon.ErrNoAction
	}
	fan, _ := args["fan"].(float64)
	if n, ok := args["fan"].(int64); ok {
		fan = float64(n)
	}
	intr, _ := args["intrusion"].(bool)
	s.mu.Lock()
	s.write(int(fan), intr)
	s.mu.Unlock()
	s.Subsystem.Wake()
	return map[string]any{"fan": int(fan), "intrusion": intr}, nil
}

// TestIgnoringASensorThroughTheCore drives the real health subsystem over the board's fixture through the real
// engine: a fan at 0 RPM and a set chassis switch are alarms; a committed row that ignores the fan (with its
// comment) clears the fan's alarms at the next reading, leaves the switch's, and the list says why; removing the row
// brings the alarms back. The first reading, with nothing ignored, is the control.
func TestIgnoringASensorThroughTheCore(t *testing.T) {
	ss := newSensorStandIn(t)
	objs := append(d2TourObjects(), &system.Health)
	b := testbox.NewWith(t, testbox.With{Objects: objs, Subsystems: []recon.Subsystem{ss}})
	b.Restart()
	root := testbox.Admin("root")
	fan := "it8786/it8786.2608/fan1"
	intr := "it8786/it8786.2608/intrusion0"
	alarms := func() map[string]string {
		ss.ReadNow(context.Background())
		m := map[string]string{}
		for _, a := range ss.Alerts(context.Background(), nil) {
			m[a.Kind] = a.Severity
		}
		return m
	}
	// A healthy board raises nothing, and the input with nothing on it is not a temperature.
	c := b.Candidate(root)
	b.Set(root, c, system.HealthSettingsPath, "", testbox.F{"sensor-interval": "45s"})
	b.MustApply(root, c)
	if m := alarms(); len(m) != 0 {
		t.Fatalf("a healthy board: %v", m)
	}
	rows, _ := ss.View(context.Background(), "", nil)
	for _, r := range rows {
		if r["sensor"] == "it8786/it8786.2608/temp3" && (r["no-probe"] != true || r["value"] != "") {
			t.Errorf("the input with nothing on it: %v", r)
		}
	}
	ss.write(0, true)
	if m := alarms(); m["fan-stopped:"+fan] != "error" || m["sensor-alarm:"+intr] != "warning" {
		t.Fatalf("a fan at 0 RPM and a set switch alarm: %v", m)
	}
	c = b.Candidate(root)
	b.Add(root, c, system.HealthSensorPath, testbox.F{"sensor": fan, "ignore": true, "comment": "fanless unit"})
	b.MustApply(root, c)
	if m := alarms(); m["fan-stopped:"+fan] != "" || m["sensor-alarm:"+intr] != "warning" {
		t.Errorf("the fan ignored, the switch not: %v", m)
	}
	rows, _ = ss.View(context.Background(), "", nil)
	for _, r := range rows {
		if r["sensor"] == fan && (r["ignored"] != true || r["ignore-comment"] != "fanless unit" || r["value"] != "0") {
			t.Errorf("the ignored fan is listed as ignored with its reason and reading: %v", r)
		}
	}
	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, system.HealthSensorPath, fan); err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c)
	if m := alarms(); m["fan-stopped:"+fan] != "error" {
		t.Errorf("no longer ignored, the alarm is back: %v", m)
	}
}

package health

import (
	"context"
	"testing"
	"time"
)

const (
	fanID  = "it8786/it8786.2608/fan1"
	intrID = "it8786/it8786.2608/intrusion0"
	probe  = "it8786/it8786.2608/temp3"
)

// A fanless board: its super-I/O chip has a fan header with no fan on it, a chassis switch the case has none for,
// and a temperature input with nothing wired to it.
func fanlessBoard(f *fx) {
	f.hwmon(0, "it8786", "it8786.2608", map[string]string{"fan1_input": "0", "fan1_min": "300", "fan1_alarm": "1",
		"intrusion0_alarm": "1", "temp1_input": "36000", "temp3_input": "-70000"})
}

func TestAnIgnoredSensorAlarmsNoMoreAndIsSaid(t *testing.T) {
	f := newFx(t)
	fanlessBoard(f)
	st := ptr(NewState())
	// The control: nothing ignored, the zero-RPM fan and the switch alarm.
	k := kinds(Evaluate(st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0))
	if k["fan-stopped:"+fanID] != "error" || k["sensor-alarm:"+fanID] != "warning" || k["sensor-alarm:"+intrID] != "warning" {
		t.Fatalf("a fan at 0 RPM with a minimum, and a switch that is set, alarm: %v", k)
	}
	// Ignoring the fan clears both its alarms at the next pass, and leaves the switch's alone.
	ign := defaults
	ign.Overrides = map[string]Limits{fanID: {Ignore: true, Comment: "fanless unit"}}
	k = kinds(Evaluate(st, ign, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(time.Minute)))
	if k["fan-stopped:"+fanID] != "" || k["sensor-alarm:"+fanID] != "" {
		t.Errorf("an ignored fan alarms: %v", k)
	}
	if k["sensor-alarm:"+intrID] != "warning" {
		t.Errorf("another sensor is not ignored with it: %v", k)
	}
	// Ignoring the switch clears it.
	ign.Overrides[intrID] = Limits{Ignore: true, Comment: "no chassis switch"}
	k = kinds(Evaluate(st, ign, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(2*time.Minute)))
	if len(k) != 0 {
		t.Errorf("both ignored, nothing alarms: %v", k)
	}
	// Not ignoring it again brings the alarms back.
	k = kinds(Evaluate(st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(3*time.Minute)))
	if k["fan-stopped:"+fanID] != "error" || k["sensor-alarm:"+intrID] != "warning" {
		t.Errorf("un-ignored, the alarms return: %v", k)
	}
	// A row that sets ignore to no is the same as no row.
	no := defaults
	no.Overrides = map[string]Limits{fanID: {Ignore: false, Comment: "was ignored"}}
	if k = kinds(Evaluate(st, no, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(4*time.Minute))); k["fan-stopped:"+fanID] != "error" {
		t.Errorf("ignore no: %v", k)
	}
}

func TestAnIgnoredSensorThatCannotBeReadOrIsGoneRaisesNothing(t *testing.T) {
	f := newFx(t)
	f.hwmon(0, "it8786", "it8786.2608", map[string]string{"fan1_input": "900", "fan1_min": "300"})
	st := ptr(NewState())
	ign := defaults
	ign.Overrides = map[string]Limits{fanID: {Ignore: true}}
	Evaluate(st, ign, f.tree().ReadHwmon(), Counters{}, nil, "", t0)
	// The control: the same fan, not ignored, that goes missing is an alarm.
	k := kinds(Evaluate(ptr(func() State { s := NewState(); Evaluate(&s, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0); return s }()), defaults, nil, Counters{}, nil, "", t0.Add(time.Minute)))
	if len(k) == 0 {
		t.Fatalf("a sensor that was read and is gone is said when it is not ignored: %v", k)
	}
	if k = kinds(Evaluate(st, ign, nil, Counters{}, nil, "", t0.Add(time.Minute))); len(k) != 0 {
		t.Errorf("an ignored sensor that is gone: %v", k)
	}
	// One that cannot be read.
	f.put("hwmon/hwmon0/fan1_input", "not a number")
	if k = kinds(Evaluate(st, ign, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(2*time.Minute))); len(k) != 0 {
		t.Errorf("an ignored sensor that cannot be read: %v", k)
	}
	if k = kinds(Evaluate(st, defaults, f.tree().ReadHwmon(), Counters{}, nil, "", t0.Add(3*time.Minute))); len(k) == 0 {
		t.Errorf("the control, not ignored: %v", k)
	}
}

func TestTheListSaysWhichSensorIsIgnoredAndWhy(t *testing.T) {
	f := newFx(t)
	fanlessBoard(f)
	s := New(Options{Tree: f.tree(), Now: func() time.Time { return t0 }})
	set := defaults
	set.Overrides = map[string]Limits{fanID: {Ignore: true, Comment: "fanless unit"}}
	s.set, s.applied = set, true
	s.ReadNow(context.Background())
	rows, _ := s.View(context.Background(), "", nil)
	by := map[string]map[string]any{}
	for _, r := range rows {
		by[r["sensor"].(string)] = r
	}
	if r := by[fanID]; r["ignored"] != true || r["ignore-comment"] != "fanless unit" || r["judged"] != false || r["value"] != "0" {
		t.Errorf("the ignored fan is shown, as ignored, with its reading: %v", r)
	}
	if r := by[intrID]; r["ignored"] != false || r["ignore-comment"] != "" || r["judged"] != true {
		t.Errorf("a sensor not ignored: %v", r)
	}
	// The input with nothing on it is no temperature: no value, never judged. A real one beside it keeps its value.
	if r := by[probe]; r["no-probe"] != true || r["value"] != "" || r["judged"] != false {
		t.Errorf("no probe: %v", r)
	}
	if r := by["it8786/it8786.2608/temp1"]; r["no-probe"] != false || r["value"] != "36" {
		t.Errorf("a real temperature: %v", r)
	}
	if k := kinds(s.Alerts(context.Background(), nil)); k["fan-stopped:"+fanID] != "" || k["sensor-alarm:"+intrID] != "warning" {
		t.Errorf("%v", k)
	}
}

func TestOnlyAnInputWithNothingOnItIsNoProbe(t *testing.T) {
	// A hot sensor with a limit, even at the top of its range, is still judged: a failing fan must not be hidden.
	hot := Sensor{ID: "x", Type: "temp", Value: 130, HasCrit: true, DriverCrit: 100, CritFrom: "driver"}
	if j := Judge(hot, Limits{}, false); j.NoProbe || !j.Judged {
		t.Errorf("130 C with a limit is a reading: %+v", j)
	}
	if j := Judge(Sensor{ID: "x", Type: "temp", Value: 127}, Limits{}, false); !j.NoProbe {
		t.Errorf("127 C with no limit is no probe: %+v", j)
	}
	if j := Judge(Sensor{ID: "x", Type: "temp", Value: -70}, Limits{}, false); !j.NoProbe {
		t.Errorf("-70 C is no probe: %+v", j)
	}
	if j := Judge(Sensor{ID: "x", Type: "temp", Value: -20}, Limits{}, false); j.NoProbe {
		t.Errorf("-20 C is a cold room: %+v", j)
	}
	if j := Judge(Sensor{ID: "x", Type: "fan", Value: -70}, Limits{}, false); j.NoProbe {
		t.Errorf("only temperatures: %+v", j)
	}
}

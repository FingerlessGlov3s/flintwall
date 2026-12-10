package clock

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
)

func kinds(a []recon.Alert) map[string]string {
	m := map[string]string{}
	for _, x := range a {
		m[x.Kind] = x.Severity
	}
	return m
}

func mk(t *testing.T, ch *chrony) (*Subsystem, string, *time.Time) {
	s, dir := newSub(t, ch, &fakeSys{})
	now := t0
	s.o.Now = func() time.Time { return now }
	os.MkdirAll(filepath.Join(dir, "rtc0"), 0o755)
	os.WriteFile(filepath.Join(dir, "rtc0", "since_epoch"), []byte(itoa(t0.Unix())), 0o644)
	return s, dir, &now
}

func TestUnsyncedAlarmWaitsAndEscalates(t *testing.T) {
	ch := &chrony{leap: "Not synchronised"}
	s, _, now := mk(t, ch)
	d := Settings{Zone: "UTC", NTPOn: true, Sources: 2}
	ctx := context.Background()
	if k := kinds(s.Alerts(ctx, d)); k["clock-unsynced"] != "" {
		t.Fatalf("raised at once: %v", k)
	}
	*now = now.Add(14 * time.Minute)
	if k := kinds(s.Alerts(ctx, d)); k["clock-unsynced"] != "" {
		t.Fatalf("raised before the grace period: %v", k)
	}
	*now = now.Add(2 * time.Minute)
	if k := kinds(s.Alerts(ctx, d)); k["clock-unsynced"] != "warning" {
		t.Fatalf("not raised after it: %v", k)
	}
	*now = now.Add(25 * time.Hour)
	if k := kinds(s.Alerts(ctx, d)); k["clock-unsynced"] != "error" {
		t.Fatalf("not an error after a day: %v", k)
	}
	// Control: synchronised clears it, and a fresh loss starts the grace period again.
	ch.leap = "Normal"
	if k := kinds(s.Alerts(ctx, d)); k["clock-unsynced"] != "" {
		t.Fatalf("still raised when synchronised: %v", k)
	}
	ch.leap = "Not synchronised"
	*now = now.Add(time.Minute)
	if k := kinds(s.Alerts(ctx, d)); k["clock-unsynced"] != "" {
		t.Fatalf("grace period not restarted: %v", k)
	}
	// No sources, or NTP off: nothing to be unsynchronised from.
	*now = now.Add(time.Hour)
	if k := kinds(s.Alerts(ctx, Settings{NTPOn: true, Sources: 0})); k["clock-unsynced"] != "" {
		t.Errorf("no sources: %v", k)
	}
	if k := kinds(s.Alerts(ctx, Settings{NTPOn: false, Sources: 2})); k["clock-unsynced"] != "" {
		t.Errorf("NTP off: %v", k)
	}
}

func TestRTCAlarms(t *testing.T) {
	ch := &chrony{leap: "Normal"}
	s, dir, now := mk(t, ch)
	ctx := context.Background()
	d := Settings{Zone: "UTC", NTPOn: true, Sources: 1}
	if k := kinds(s.Alerts(ctx, d)); len(k) != 0 {
		t.Fatalf("a healthy box raises nothing: %v", k)
	}
	os.WriteFile(filepath.Join(dir, "procrtc"), []byte("batt_status\t: okay\n"), 0o644)
	if k := kinds(s.Alerts(ctx, d)); len(k) != 0 {
		t.Fatalf("a good battery: %v", k)
	}
	os.WriteFile(filepath.Join(dir, "procrtc"), []byte("batt_status\t: dead\n"), 0o644)
	if k := kinds(s.Alerts(ctx, d)); k["clock-rtc-battery"] != "warning" {
		t.Errorf("battery: %v", k)
	}
	// Drift over a minute while synchronised and rtcsync is off; within a minute, or rtcsync on, nothing.
	os.WriteFile(filepath.Join(dir, "rtc0", "since_epoch"), []byte(itoa(t0.Add(-61*time.Second).Unix())), 0o644)
	if k := kinds(s.Alerts(ctx, d)); k["clock-rtc-drift"] != "warning" {
		t.Errorf("drift: %v", k)
	}
	d.RTCSync = true
	if k := kinds(s.Alerts(ctx, d)); k["clock-rtc-drift"] != "" {
		t.Errorf("rtcsync on keeps the RTC right: %v", k)
	}
	d.RTCSync = false
	os.WriteFile(filepath.Join(dir, "rtc0", "since_epoch"), []byte(itoa(t0.Add(-59*time.Second).Unix())), 0o644)
	if k := kinds(s.Alerts(ctx, d)); k["clock-rtc-drift"] != "" {
		t.Errorf("59 s is within a minute: %v", k)
	}
	_ = now
}

func TestNoRTCSeverityFollowsSources(t *testing.T) {
	s, dir, _ := mk(t, &chrony{leap: "Normal"})
	os.RemoveAll(filepath.Join(dir, "rtc0"))
	ctx := context.Background()
	if k := kinds(s.Alerts(ctx, Settings{NTPOn: true, Sources: 1})); k["clock-no-rtc"] != "info" {
		t.Errorf("with a source: %v", k)
	}
	if k := kinds(s.Alerts(ctx, Settings{})); k["clock-no-rtc"] != "warning" {
		t.Errorf("with none: %v", k)
	}
}

func TestWasBehindUntilTheFirstSync(t *testing.T) {
	ch := &chrony{leap: "Not synchronised"}
	s, dir, _ := mk(t, ch)
	os.WriteFile(filepath.Join(dir, "record"), []byte("floor\n"), 0o644)
	ctx := context.Background()
	d := Settings{NTPOn: true, Sources: 1}
	if k := kinds(s.Alerts(ctx, d)); k["clock-was-behind"] != "warning" {
		t.Fatalf("after a floor boot: %v", k)
	}
	ch.leap = "Normal"
	if k := kinds(s.Alerts(ctx, d)); k["clock-was-behind"] != "" {
		t.Errorf("cleared by the first sync: %v", k)
	}
	// Control: a boot from the RTC raises nothing.
	s2, dir2, _ := mk(t, &chrony{leap: "Not synchronised"})
	os.WriteFile(filepath.Join(dir2, "record"), []byte("rtc\n"), 0o644)
	if k := kinds(s2.Alerts(ctx, d)); k["clock-was-behind"] != "" {
		t.Errorf("rtc boot: %v", k)
	}
}

func TestSteppedAfterSyncOnly(t *testing.T) {
	ch := &chrony{leap: "Normal"}
	s, dir, now := mk(t, ch)
	ctx := context.Background()
	d := Settings{NTPOn: true, Sources: 1, StepThresh: time.Second}
	log := filepath.Join(dir, "chronyd.log")
	os.WriteFile(log, []byte("System clock wrong by 5.000 seconds\n"), 0o644) // before this start: not raised
	if k := kinds(s.Alerts(ctx, d)); k["clock-stepped"] != "" {
		t.Fatalf("an old step: %v", k)
	}
	f, _ := os.OpenFile(log, os.O_APPEND|os.O_WRONLY, 0)
	f.WriteString("System clock was stepped by 0.500 seconds\n") // under the threshold
	if k := kinds(s.Alerts(ctx, d)); k["clock-stepped"] != "" {
		t.Fatalf("a small step: %v", k)
	}
	f.WriteString("System clock was stepped by -12.250 seconds\n")
	f.Close()
	if k := kinds(s.Alerts(ctx, d)); k["clock-stepped"] != "warning" {
		t.Fatalf("a large step: %v", k)
	}
	*now = now.Add(23 * time.Hour)
	if k := kinds(s.Alerts(ctx, d)); k["clock-stepped"] != "warning" {
		t.Errorf("gone early: %v", k)
	}
	*now = now.Add(2 * time.Hour)
	if k := kinds(s.Alerts(ctx, d)); k["clock-stepped"] != "" {
		t.Errorf("kept past a day: %v", k)
	}
}

func TestLeapListExpired(t *testing.T) {
	s, dir, _ := mk(t, &chrony{leap: "Normal"})
	ctx := context.Background()
	os.WriteFile(filepath.Join(dir, "leap"), []byte("#@ 4102444800\n"), 0o644) // 2030
	if k := kinds(s.Alerts(ctx, Settings{NTPOn: true, Sources: 1})); k["clock-leap-list-expired"] != "" {
		t.Errorf("a list that has not expired: %v", k)
	}
	os.WriteFile(filepath.Join(dir, "leap"), []byte("#@ 3000000000\n"), 0o644) // 1995
	if k := kinds(s.Alerts(ctx, Settings{NTPOn: true, Sources: 1})); k["clock-leap-list-expired"] != "info" {
		t.Errorf("an expired list: %v", k)
	}
}

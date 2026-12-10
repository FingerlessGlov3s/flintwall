package update

import (
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
)

func byKind(a []recon.Alert) map[string]recon.Alert {
	m := map[string]recon.Alert{}
	for _, x := range a {
		m[x.Kind] = x
	}
	return m
}

func baseIn() AlertInput {
	return AlertInput{
		Settings: Settings{Channel: "testing", Interval: 24 * time.Hour, Stale: 7 * 24 * time.Hour, Overdue: 14 * 24 * time.Hour},
		Now:      t0,
		Flow:     flowState{First: t0.Add(-time.Hour), LastOK: t0.Add(-time.Hour)},
		Status:   &box.Status{Version: "1.0.0", Alpine: "v3.24", Check: &fetch.CheckRecord{Time: t0.Add(-time.Hour), OK: true}},
	}
}

func offer(version, sev, status string, released time.Time) fetch.Offer {
	return fetch.Offer{Version: version, Severity: sev, Status: status, Released: released, Channel: "testing", Alpine: "v3.24"}
}

// A-1397: a quiet box raises nothing. The control for every other case.
func TestNothingToSay(t *testing.T) {
	if a := Judge(baseIn()); len(a) != 0 {
		t.Errorf("a box that checked an hour ago and is up to date raised %v", a)
	}
}

func TestAvailableIsInfoAndSecurityIsNot(t *testing.T) {
	in := baseIn()
	in.Status.Check.Available = []fetch.Offer{offer("1.1.0", "bugfix", "available", t0.Add(-48*time.Hour))}
	a := byKind(Judge(in))
	if x, ok := a[KindAvailable]; !ok || x.Severity != "info" || !strings.Contains(x.Detail, "1.1.0") {
		t.Errorf("update-available: %+v", x)
	}
	if _, ok := a[KindSecurity]; ok {
		t.Error("a non-security release raised update-security")
	}
	// The newest available release is the one named.
	in.Status.Check.Available = append(in.Status.Check.Available, offer("1.2.0", "feature", "available", t0))
	if x := byKind(Judge(in))[KindAvailable]; !strings.Contains(x.Detail, "1.2.0") {
		t.Errorf("the newest is not the one named: %s", x.Detail)
	}
	// A release at or below the running version is not news.
	in.Status.Check.Available = []fetch.Offer{offer("1.0.0", "bugfix", "available", t0)}
	if a := Judge(in); len(a) != 0 {
		t.Errorf("the running version was announced: %v", a)
	}
}

// A-1397: warning at once, error at security-overdue, critical at 30 days, by the release's age.
func TestSecurityEscalatesAtItsThresholds(t *testing.T) {
	overdue := 14 * 24 * time.Hour
	for _, c := range []struct {
		age  time.Duration
		want string
	}{
		{0, "warning"},
		{overdue - time.Second, "warning"},
		{overdue, "error"},
		{30*24*time.Hour - time.Second, "error"},
		{30 * 24 * time.Hour, "critical"},
		{90 * 24 * time.Hour, "critical"},
	} {
		in := baseIn()
		in.Status.Check.Available = []fetch.Offer{offer("1.0.1", "security", "available", t0.Add(-c.age))}
		x, ok := byKind(Judge(in))[KindSecurity]
		if !ok || x.Severity != c.want {
			t.Errorf("age %v: %+v, want %s", c.age, x, c.want)
		}
	}
	// A shorter security-overdue moves the error threshold.
	in := baseIn()
	in.Settings.Overdue = 24 * time.Hour
	in.Status.Check.Available = []fetch.Offer{offer("1.0.1", "security", "available", t0.Add(-25*time.Hour))}
	if x := byKind(Judge(in))[KindSecurity]; x.Severity != "error" {
		t.Errorf("1d overdue, 25h old: %s", x.Severity)
	}
}

// A-1397: holding or skipping a security release does not silence it. Control: skipping a
// non-security release does.
func TestSkippedAndHeldSecurityStillAlarm(t *testing.T) {
	for _, status := range []string{"skipped", "held"} {
		in := baseIn()
		in.Status.Check.Available = []fetch.Offer{offer("1.0.1", "security", status, t0)}
		a := byKind(Judge(in))
		x, ok := a[KindSecurity]
		if !ok || !strings.Contains(x.Detail, status) {
			t.Errorf("%s security release: %+v", status, x)
		}
		if _, ok := a[KindAvailable]; ok {
			t.Errorf("a %s release was announced as available", status)
		}
	}
	in := baseIn()
	in.Status.Check.Available = []fetch.Offer{offer("1.0.1", "bugfix", "skipped", t0)}
	if a := Judge(in); len(a) != 0 {
		t.Errorf("control: a skipped bugfix raised %v", a)
	}
}

func TestSecurityClearsWhenRunningCatchesUp(t *testing.T) {
	in := baseIn()
	in.Status.Check.Available = []fetch.Offer{offer("1.0.1", "security", "available", t0)}
	if _, ok := byKind(Judge(in))[KindSecurity]; !ok {
		t.Fatal("control: not raised")
	}
	in.Status.Version = "1.0.1"
	if a := Judge(in); len(a) != 0 {
		t.Errorf("still raised on the version it is about: %v", a)
	}
}

func TestStaleAtExactlyCheckStale(t *testing.T) {
	stale := 7 * 24 * time.Hour
	in := baseIn()
	in.Flow.LastOK = t0.Add(-stale + time.Second)
	in.Status.Check = &fetch.CheckRecord{Time: in.Flow.LastOK, OK: true}
	if _, ok := byKind(Judge(in))[KindStale]; ok {
		t.Error("stale a second early")
	}
	in.Flow.LastOK = t0.Add(-stale)
	in.Status.Check = &fetch.CheckRecord{Time: in.Flow.LastOK, OK: true}
	if x, ok := byKind(Judge(in))[KindStale]; !ok || x.Severity != "warning" {
		t.Errorf("not stale at exactly check-stale: %+v", x)
	}
	// An expired index is not a success: the record says not OK, and the older success counts.
	in.Status.Check = &fetch.CheckRecord{Time: t0.Add(-time.Minute), OK: false, Code: fetch.ErrExpired}
	if _, ok := byKind(Judge(in))[KindStale]; !ok {
		t.Error("a failed check counted as a success")
	}
	// A manual fw-update check by hand counts: the box did check.
	in.Status.Check = &fetch.CheckRecord{Time: t0.Add(-time.Minute), OK: true}
	if _, ok := byKind(Judge(in))[KindStale]; ok {
		t.Error("a good check by hand did not count")
	}
	// A box that never checked counts from when it first ran.
	in = baseIn()
	in.Flow = flowState{First: t0.Add(-stale)}
	in.Status.Check = nil
	if _, ok := byKind(Judge(in))[KindStale]; !ok {
		t.Error("a box that has never checked is never stale")
	}
}

func TestOffAndNoSource(t *testing.T) {
	in := baseIn()
	in.Settings.Channel = "none"
	in.Flow.LastOK = t0.Add(-365 * 24 * time.Hour)
	in.Status.Check.Available = []fetch.Offer{offer("1.0.1", "security", "available", t0)}
	a := byKind(Judge(in))
	if x, ok := a[KindOff]; !ok || x.Severity != "info" {
		t.Errorf("update-off: %+v", x)
	}
	for _, k := range []string{KindStale, KindNoSource, KindAvailable, KindSecurity} {
		if _, ok := a[k]; ok {
			t.Errorf("channel=none still raised %s", k)
		}
	}
	// No source: a warning at once, and no stale alarm on top of it.
	in = baseIn()
	in.SourcesWhy = "the image's list is empty until public releases (A-1393)"
	in.Flow.LastOK = time.Time{}
	in.Flow.First = t0.Add(-365 * 24 * time.Hour)
	in.Status.Check = nil
	a = byKind(Judge(in))
	if x, ok := a[KindNoSource]; !ok || x.Severity != "warning" || !strings.Contains(x.Detail, "empty") {
		t.Errorf("update-no-source: %+v", x)
	}
	if _, ok := a[KindStale]; ok {
		t.Error("update-check-stale on a box that has no source")
	}
	// Control: with a source it is silent about sources.
	in.SourcesWhy = ""
	if _, ok := byKind(Judge(in))[KindNoSource]; ok {
		t.Error("update-no-source with a source")
	}
}

func TestIndexExpiredNamesTheClock(t *testing.T) {
	in := baseIn()
	in.Status.Index = &box.IndexState{Version: 4, Expires: t0.Add(-time.Hour)}
	in.ClockState = "Leap status Not synchronised"
	x, ok := byKind(Judge(in))[KindIndexExpired]
	if !ok || x.Severity != "warning" || !strings.Contains(x.Detail, "Not synchronised") {
		t.Errorf("update-index-expired: %+v", x)
	}
	in.Status.Index.Expires = t0.Add(time.Second)
	if _, ok := byKind(Judge(in))[KindIndexExpired]; ok {
		t.Error("control: an index not yet expired raised the alarm")
	}
	in.Status.Index.Expires = t0 // expiry is exclusive of the instant itself, as fw-update judges it
	if _, ok := byKind(Judge(in))[KindIndexExpired]; !ok {
		t.Error("an index expiring this very second is not expired")
	}
}

func TestAlpineEOLThresholds(t *testing.T) {
	day := 24 * time.Hour
	for _, c := range []struct {
		left time.Duration
		want string // empty: no alarm
	}{
		{91 * day, ""}, {90 * day, "warning"}, {31 * day, "warning"}, {30 * day, "error"}, {day, "error"}, {0, "error"}, {-day, "error"},
	} {
		in := baseIn()
		in.Status.AlpineEOL = t0.Add(c.left).Format(time.RFC3339)
		x, ok := byKind(Judge(in))[KindAlpineEOL]
		if c.want == "" && ok || c.want != "" && (!ok || x.Severity != c.want) {
			t.Errorf("%v left: %+v, want %q", c.left, x, c.want)
		}
	}
	in := baseIn()
	in.Status.AlpineEOL = "not a date"
	if a := Judge(in); len(a) != 0 {
		t.Errorf("an unreadable date raised %v", a)
	}
}

// fw-update's own alarms pass through with the severity it wrote.
func TestFwUpdateAlarmsPassThrough(t *testing.T) {
	in := baseIn()
	in.Status.Alarms = []box.Alarm{{Kind: "update-reverted", Severity: "error", Detail: "1.1.0 reverted"}, {Kind: "update-no-watchdog", Severity: "warning", Detail: "none"}}
	a := byKind(Judge(in))
	if a["update-reverted"].Severity != "error" || a["update-no-watchdog"].Detail != "none" {
		t.Errorf("%v", a)
	}
	// Even with the channel off: a reverted trial is still true.
	in.Settings.Channel = "none"
	if _, ok := byKind(Judge(in))["update-reverted"]; !ok {
		t.Error("channel=none hid fw-update's own alarm")
	}
}

func TestNothingBeforeTheFirstStatus(t *testing.T) {
	in := baseIn()
	in.Status = nil
	// It raises nothing; it only holds what was saved.
	for _, a := range Judge(in) {
		if a.Kind != "" {
			t.Errorf("an alarm from nothing: %v", a)
		}
	}
	in.Settings.Channel = "none"
	if _, ok := byKind(Judge(in))[KindOff]; !ok {
		t.Error("update-off needs only the settings")
	}
}

// Until fw-update's status has been read since the core started, its alarms and the end-of-support and
// stale-check alarms are not judged: the pass holds the saved ones ("update-"), where it used to report none and
// clear them. With the status read (the control) there is no hold.
func TestAlarmsAreHeldUntilTheUpdateToolHasBeenRead(t *testing.T) {
	holds := func(as []recon.Alert) bool {
		for _, a := range as {
			if a.Kind == "" && slices.Contains(a.Hold, "update-") {
				return true
			}
		}
		return false
	}
	in := baseIn()
	in.Status = nil
	if !holds(Judge(in)) {
		t.Errorf("an unread tool's alarms are not held: %v", Judge(in))
	}
	if holds(Judge(baseIn())) {
		t.Error("a tool that was read holds alarms")
	}
}

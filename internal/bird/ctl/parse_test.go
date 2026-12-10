package ctl

import (
	"testing"
	"time"
)

// A time BIRD prints with its offset names the instant whatever zone the reader's process has, and a BIRD in
// another zone than the core's is read right. The control is the old text with no offset, which reads an hour or more
// out when the two zones differ (so the test can fail), and a time that does not parse is not a time.
func TestParseTimeWithOffsetIgnoresTheLocalZone(t *testing.T) {
	was := time.Local
	t.Cleanup(func() { time.Local = was })
	want := time.Date(2026, 11, 7, 6, 0, 1, 0, time.UTC)
	for _, zone := range []struct {
		name string
		loc  *time.Location
	}{{"UTC", time.UTC}, {"+0530", time.FixedZone("kolkata", 5*3600+1800)}, {"-0500", time.FixedZone("new-york", -5*3600)}} {
		time.Local = zone.loc
		got, ok := ParseTime("2026-11-07 11:30:01+0530")
		if !ok || !got.Equal(want) {
			t.Errorf("core in %s: %v %v, want %v", zone.name, got, ok, want)
		}
		if got, ok := ParseTime("2026-11-07 01:00:01-0500"); !ok || !got.Equal(want) {
			t.Errorf("core in %s, a time west of Greenwich: %v %v, want %v", zone.name, got, ok, want)
		}
		// A time with no offset is the core's zone: right only when both zones agree.
		old, ok := ParseTime("2026-11-07 11:30:01.250")
		if !ok || old.Equal(want.Add(250*time.Millisecond)) == (zone.name != "+0530") {
			t.Errorf("core in %s: the text with no offset read as %v", zone.name, old)
		}
	}
	for _, bad := range []string{"", "unknown", "2026-11-07 11:30:01+05", "11:30:01+0530"} {
		if got, ok := ParseTime(bad); ok {
			t.Errorf("%q read as %v", bad, got)
		}
	}
}

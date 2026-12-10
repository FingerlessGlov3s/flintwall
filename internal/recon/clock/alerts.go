package clock

import (
	"context"
	"fmt"
	"time"

	"flintwall.org/flintwall/internal/alarm"
	"flintwall.org/flintwall/internal/chronylog"
	"flintwall.org/flintwall/internal/recon"
)


// stepsSince counts the steps in chronyd's log and returns the last one's size in seconds.
func (s *Subsystem) steps() (n int, last float64) {
	if s.o.ChronyLog == "" {
		return 0, 0
	}
	n, _, secs := chronylog.For(s.o.ChronyLog).Steps()
	return n, chronylog.Seconds(secs)
}

// Alerts implements recon.Alerter: the clock cannot be trusted.
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, _ := desired.(Settings)
	now := s.o.Now()
	running, synced := s.chrony(ctx)
	rtc := s.ReadRTC()
	rec, _ := read(s.o.Record)
	var out []recon.Alert

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.firstRunAt.IsZero() {
		s.firstRunAt = now
	}
	if synced {
		s.everSynced = true
	}

	// clock-unsynced: sources exist and NTP is on, and the clock is not synchronised after the grace
	// period, counted from the first look or from the moment it stopped being synchronised.
	if d.NTPOn && d.Sources > 0 && !synced {
		if s.unsyncedFrom.IsZero() {
			s.unsyncedFrom = now
		}
		if now.Sub(s.unsyncedFrom) >= s.o.UnsyncedAfter {
			sev := alarm.Warning
			if now.Sub(s.unsyncedFrom) >= 24*time.Hour+s.o.UnsyncedAfter {
				sev = alarm.Error
			}
			why := "the time client is not running"
			if running {
				why = "the time client has not synchronised"
			}
			out = append(out, recon.Alert{Kind: "clock-unsynced", Severity: sev, Detail: fmt.Sprintf("%d sources are set, and %s for %s", d.Sources, why, now.Sub(s.unsyncedFrom).Round(time.Minute))})
		}
	} else {
		s.unsyncedFrom = time.Time{}
	}

	// clock-stepped: a step larger than makestep-threshold after the first sync. The log is counted
	// from the first look, so a step before this start is not raised again.
	n, last := s.steps()
	if !s.stepBaseSet {
		s.stepBase, s.stepBaseSet = n, true
	}
	if n > s.stepBase && s.everSynced && d.StepThresh > 0 && abs(last) > d.StepThresh.Seconds() {
		s.stepBase, s.stepAt, s.stepText = n, now, fmt.Sprintf("the clock was stepped by %.3f s, more than the %s a step is expected to be", last, d.StepThresh)
	} else if n > s.stepBase {
		s.stepBase = n
	}
	if !s.stepAt.IsZero() {
		if now.Sub(s.stepAt) < 24*time.Hour {
			out = append(out, recon.Alert{Kind: "clock-stepped", Severity: alarm.Warning, Detail: s.stepText})
		} else {
			s.stepAt = time.Time{}
		}
	}

	if rec == "floor" && !s.everSynced {
		out = append(out, recon.Alert{Kind: "clock-was-behind", Severity: alarm.Warning,
			Detail: "the clock was behind the image's build time or the last time the box saw, and was moved forward to it at boot; it is not a measured time until a source answers"})
	}

	if !rtc.Present {
		sev, why := alarm.Info, "the box has no hardware clock, so it starts from the floor at every boot"
		if d.Sources == 0 {
			sev, why = alarm.Warning, "the box has no hardware clock and no time source, so after a reboot its clock is the floor, not the time"
		}
		out = append(out, recon.Alert{Kind: "clock-no-rtc", Severity: sev, Detail: why})
	} else {
		if rtc.Battery != "" && rtc.Battery != "okay" {
			out = append(out, recon.Alert{Kind: "clock-rtc-battery", Severity: alarm.Warning, Detail: "the hardware clock's battery reads " + rtc.Battery})
		}
		if synced && !d.RTCSync && !rtc.Time.IsZero() {
			if off := rtc.Time.Sub(now.Truncate(time.Second)); off > time.Minute || off < -time.Minute {
				out = append(out, recon.Alert{Kind: "clock-rtc-drift", Severity: alarm.Warning, Detail: "the hardware clock is " + off.Round(time.Second).String() + " from the system clock; sync-rtc writes the system time to it"})
			}
		}
	}

	if exp, ok := LeapExpiry(s.o.LeapList); ok && now.After(exp) {
		out = append(out, recon.Alert{Kind: "clock-leap-list-expired", Severity: alarm.Info, Detail: "the leap second list expired on " + exp.UTC().Format("2006-01-02") + "; a newer image carries a newer list"})
	}
	return out
}

func abs(f float64) float64 {
	if f < 0 {
		return -f
	}
	return f
}

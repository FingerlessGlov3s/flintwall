package update

import (
	"context"
	"fmt"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/index"
	"flintwall.org/flintwall/internal/update/release"
)

// The alarm kinds (A-1397). Each is raised once with a severity, and cleared when its condition
// ends. fw-update's own (update-floor, update-below-floor,
// update-key-chain, update-trial) come from its alarm.json through its status, with the severity
// it wrote, and fw-update clears them.
const (
	KindAvailable    = "update-available"
	KindSecurity     = "update-security"
	KindStale        = "update-check-stale"
	KindOff          = "update-off"
	KindNoSource     = "update-no-source"
	KindIndexExpired = "update-index-expired"
	KindAlpineEOL    = "update-alpine-eol"
	// KindMissed is an install scheduled for a time the core was not running: it was cancelled, not
	// started late. It stays until the next install starts.
	KindMissed = "update-schedule-missed"
	// KindRunGroup is an updater run refused because it could not have a control group of its own,
	// or runs left by an earlier start that could not be ended (A-2068). It clears at the next run
	// that has its group.
	KindRunGroup = "update-run-group"
)

// Alerts implements recon.Alerter. It reads what the last status snapshot holds and judges it by
// the clock, so it never runs a program: the reconcile that calls it is not held up by fw-update.
func (s *Subsystem) Alerts(_ context.Context, desired recon.State) []recon.Alert {
	st, _ := desired.(Settings)
	return s.alerts(st)
}

func (s *Subsystem) alerts(st Settings) []recon.Alert {
	if s.inert() {
		return nil
	}
	s.mu.Lock()
	s.loadFlow()
	in := AlertInput{Settings: st, Now: s.o.Now(), Flow: s.flow, GroupError: s.groupErr}
	if s.snap.St != nil {
		c := *s.snap.St
		in.Status = &c
	}
	s.mu.Unlock()
	in.SourcesWhy = ""
	if len(st.Sources) == 0 {
		_, in.SourcesWhy = s.sources(st)
	}
	// Only when the alarm is judged: asking chrony is a program run.
	if s.o.ClockState != nil && in.Status != nil && in.Status.Index != nil && !in.Now.Before(in.Status.Index.Expires) {
		in.ClockState = s.o.ClockState()
	}
	return Judge(in)
}

// AlertInput is what the alarms are judged from.
type AlertInput struct {
	Settings Settings
	Now      time.Time
	Flow     flowState
	// Status is fw-update status, or nil before the first was read.
	Status *box.Status
	// SourcesWhy is why there is no source, or empty when there is one.
	SourcesWhy string
	// ClockState is chrony's state, put in the expired-index alarm.
	ClockState string
	// GroupError is why the last updater run could not have its control group, or empty.
	GroupError string
}

// Judge is the alarm rules: pure, so the thresholds are tested where they fall.
func Judge(in AlertInput) []recon.Alert {
	var out []recon.Alert
	add := func(kind, sev, detail string) {
		out = append(out, recon.Alert{Kind: kind, Severity: sev, Detail: detail})
	}
	st := in.Settings
	if st.Channel == "none" {
		add(KindOff, "info", "channel is none: no check runs and no release is announced")
	} else if in.SourcesWhy != "" {
		add(KindNoSource, "warning", in.SourcesWhy+": no check runs")
	}
	if in.Flow.Missed != "" {
		add(KindMissed, "warning", in.Flow.Missed)
	}
	if in.GroupError != "" {
		add(KindRunGroup, "error", in.GroupError+": no check or download runs until it can")
	}
	switch w := in.Flow.Install; {
	case in.Flow.DownloadFailures >= DownloadFailureAlarm:
		add(KindDownload, "warning", fmt.Sprintf("the download failed %d times in a row: %s", in.Flow.DownloadFailures, in.Flow.DownloadError))
	case w != nil && w.State == StWaitingRoute && !w.Since.IsZero() && in.Now.Sub(w.Since) >= WaitAlarm:
		add(KindDownload, "warning", fmt.Sprintf("the download has waited %s for a route download-via allows", in.Now.Sub(w.Since).Round(time.Minute)))
	}
	if in.Status == nil {
		// fw-update has not been read since the core started: its alarms, the end-of-support alarm and the stale-check
		// alarm are not judged, so the ones saved stay as they are until it is, and are not cleared.
		return append(out, recon.HoldOnly("update-"))
	}
	// fw-update's own alarms, as it wrote them.
	for _, a := range in.Status.Alarms {
		add(a.Kind, a.Severity, a.Detail)
	}
	if eol := in.Status.AlpineEOL; eol != "" {
		if t, err := time.Parse(time.RFC3339, eol); err == nil {
			left := t.Sub(in.Now)
			switch {
			case left <= 0:
				add(KindAlpineEOL, "error", fmt.Sprintf("Alpine %s ended support on %s: update to a release on a supported branch", in.Status.Alpine, t.UTC().Format("2006-01-02")))
			case left <= 30*24*time.Hour:
				add(KindAlpineEOL, "error", fmt.Sprintf("Alpine %s ends support on %s, in under 30 days", in.Status.Alpine, t.UTC().Format("2006-01-02")))
			case left <= 90*24*time.Hour:
				add(KindAlpineEOL, "warning", fmt.Sprintf("Alpine %s ends support on %s, in under 90 days", in.Status.Alpine, t.UTC().Format("2006-01-02")))
			}
		}
	}
	if st.Channel == "none" {
		return out
	}
	// A check that has not worked for check-stale. An expired index is not a success.
	last := in.Flow.LastOK
	if c := in.Status.Check; c != nil && c.OK && c.Time.After(last) {
		last = c.Time
	}
	if last.IsZero() {
		last = in.Flow.First
	}
	if in.SourcesWhy == "" && st.Stale > 0 && !last.IsZero() && in.Now.Sub(last) >= st.Stale {
		add(KindStale, "warning", fmt.Sprintf("no check has worked for %s (since %s)", st.Stale, last.UTC().Format("2006-01-02")))
	}
	if ix := in.Status.Index; ix != nil && !in.Now.Before(ix.Expires) {
		d := fmt.Sprintf("the newest index, version %d, expired at %s by this clock", ix.Version, ix.Expires.UTC().Format(time.RFC3339))
		if in.ClockState != "" {
			d += "; the clock: " + in.ClockState
		} else {
			d += "; if the clock is wrong, that is the cause"
		}
		add(KindIndexExpired, "warning", d)
	}
	if c := in.Status.Check; c != nil {
		running := in.Status.Version
		var avail, sec *fetch.Offer
		for i := range c.Available {
			o := &c.Available[i]
			if running != "" && release.CompareVersions(o.Version, running) <= 0 {
				continue
			}
			// A security release alarms whatever the operator did to it: skipping or holding it does not
			// make it safe.
			if o.Severity == "security" && (sec == nil || release.CompareVersions(o.Version, sec.Version) > 0) {
				sec = o
			}
			if o.Status == "available" || o.Status == "step-first" {
				if avail == nil || release.CompareVersions(o.Version, avail.Version) > 0 {
					avail = o
				}
			}
		}
		if sec != nil {
			sev := index.Urgency(index.Offer{Severity: sec.Severity, Released: sec.Released}, in.Now, st.Overdue)
			d := fmt.Sprintf("%s is a security release", sec.Version)
			if len(sec.Advisories) > 0 {
				d += " (" + strings.Join(sec.Advisories, ", ") + ")"
			}
			d += ", newer than this box's " + running
			if sec.Status == "skipped" || sec.Status == "held" {
				d += "; it is " + sec.Status + " by the operator, which does not make it safe"
			}
			add(KindSecurity, sev, d)
		}
		if avail != nil {
			d := fmt.Sprintf("%s is available (this box runs %s)", avail.Version, running)
			if avail.Status == "step-first" && avail.Step != "" {
				d += ", through " + avail.Step + " first"
			}
			add(KindAvailable, "info", d)
		}
	}
	return out
}

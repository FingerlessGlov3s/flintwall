package update

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/box"
	"flintwall.org/flintwall/internal/update/fetch"
	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/trial"
)

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{system.UpdatePath} }

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string {
	return []string{system.UpdateBEPath, system.UpdateHistoryPath}
}

// current returns the status snapshot, reading it first if there is none yet. The caller has not
// got s.mu.
func (s *Subsystem) current(ctx context.Context) snapshot {
	s.mu.Lock()
	sn := s.snap
	s.mu.Unlock()
	if sn.St == nil {
		s.refreshStatus(ctx)
		s.mu.Lock()
		sn = s.snap
		s.mu.Unlock()
	}
	return sn
}

// NextCheck is when the next scheduled check falls, or the zero time with none scheduled.
func (s *Subsystem) nextCheck(st Settings, now time.Time) time.Time {
	if s.inert() || st.Channel == "none" || st.Interval <= 0 {
		return time.Time{}
	}
	if _, bad := s.sources(st); bad != "" {
		return time.Time{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loadFlow()
	if s.flow.Interval == 0 || time.Duration(s.flow.Interval)*time.Second != st.Interval {
		return time.Time{} // the slot for this interval is picked when the schedule next runs
	}
	next := NextSlot(now, st.Interval, time.Duration(s.flow.Offset)*time.Second)
	if !s.flow.RetryAt.IsZero() && s.flow.RetryAt.Before(next) {
		next = s.flow.RetryAt
	}
	if !s.catchup.IsZero() && s.catchup.Before(next) {
		next = s.catchup
	}
	return next
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	if s.inert() {
		return map[string]any{"state": "unavailable: this daemon has no fw-update (--fw-update)"}, nil
	}
	st := settingsFromRow(row)
	sn := s.current(ctx)
	now := s.o.Now()
	out := map[string]any{"scheduled": "", "reboot-at": "", "preflight": []string{}, "progress": "", "download-via": s.viaText(st)}
	s.mu.Lock()
	checking := s.checking
	s.loadFlow()
	var in installState
	if s.flow.Install != nil {
		in = *s.flow.Install
	}
	var report *reportDoc
	if s.flow.Report != nil {
		c := *s.flow.Report
		report = &c
	}
	s.mu.Unlock()
	if report != nil {
		out["preflight"] = reportLines(report)
	}
	out["progress"] = s.progressText(in)
	if in.State == StScheduled && !in.At.IsZero() {
		out["scheduled"] = fmt.Sprintf("%s, %s, by %s", rfc(in.At), orWord(in.File, in.Version), orWord(in.By, "unknown"))
	}
	if in.State == StArmed && !in.RebootAt.IsZero() {
		out["reboot-at"] = rfc(in.RebootAt)
	}
	if sn.St == nil {
		out["state"] = "unknown: " + sn.Err
		out["next-check"] = rfc(s.nextCheck(st, now))
		return out, nil
	}
	b := sn.St
	out["running-version"], out["alpine-branch"], out["kernel"], out["zfs"] = b.Version, b.Alpine, b.Kernel, b.ZFS
	state := b.State
	if b.Reason != "" {
		state += ": " + b.Reason
	}
	// The install's own state is the core's while it is before the reboot; after it the trial is
	// fw-update's, and its state is read from fw-update.
	switch in.State {
	case StDownloading, StPreflight, StPreparing, StPrepared, StScheduled, StArmed, StRebooting:
		state = in.State
	case StWaitingRoute:
		s.mu.Lock()
		state = StWaitingRoute + ": " + answerText(s.route)
		s.mu.Unlock()
	case StFailed:
		state = "failed: " + in.Reason
	}
	if checking && state == "idle" {
		state = "checking"
	}
	if sn.Err != "" {
		state += " (the last read of fw-update failed: " + sn.Err + ")"
	}
	out["state"] = state
	out["security-floor"] = b.Floor
	if b.FloorError != "" {
		out["security-floor"] = "damaged: " + b.FloorError
	}
	below := []string{}
	for _, o := range b.BelowFloor {
		j, _ := json.Marshal(o)
		below = append(below, string(j))
	}
	out["below-floor"] = below
	out["trusted-keys"] = append([]string{}, b.TrustedKeys...)
	if b.ChainWarning != "" {
		out["trusted-keys"] = append(out["trusted-keys"].([]string), "key chain: "+b.ChainWarning)
	}
	out["board-self-test"] = jsonString(b.SelfTest)
	out["watchdog"] = b.Watchdog
	if b.Trial != nil {
		out["trial"] = trialText(b)
	} else {
		out["trial"] = ""
	}
	out["staged-files"] = s.stagedRows()
	out["alpine-eol"] = b.AlpineEOL
	out["downtime"] = lastDowntime(b)

	avail := []string{}
	if c := b.Check; c != nil && c.Code != fetch.ErrExpired {
		for _, o := range c.Available {
			if release.CompareVersions(o.Version, b.Version) <= 0 {
				continue
			}
			avail = append(avail, offerLine(o))
		}
	}
	out["available"] = avail
	out["index"] = indexText(b.Index, now, b.IndexError)
	out["last-check"], out["result"] = "", ""
	if c := b.Check; c != nil {
		out["last-check"] = rfc(c.Time)
		if c.OK {
			out["result"] = "ok"
		} else {
			out["result"] = c.Code + ": " + c.Error
		}
	}
	out["next-check"] = rfc(s.nextCheck(st, now))
	return out, nil
}

// reportLines are the last preflight, one line a check, headed by what it was of.
func reportLines(r *reportDoc) []string {
	what := "install of"
	if r.Check {
		what = "check of"
	}
	head := fmt.Sprintf("%s %s at %s: ", what, orWord(r.File, r.Version), rfc(r.Time))
	if r.OK {
		head += "passed"
	} else {
		head += "refused: " + r.Error
	}
	out := []string{head}
	return append(out, rowLines(r.Rows)...)
}

func rowLines(rows []trial.PreflightRow) []string {
	out := []string{}
	for _, x := range rows {
		l := fmt.Sprintf("%s: %s %s", x.Name, x.Status, x.Value)
		if x.Threshold != "" {
			l += " (needs " + x.Threshold + ")"
		}
		if x.Code != "" {
			l += " " + x.Code
		}
		out = append(out, l)
	}
	return out
}

func jsonString(v any) string {
	if v == nil {
		return ""
	}
	b, err := json.Marshal(v)
	if err != nil || string(b) == "null" {
		return ""
	}
	return string(b)
}

func offerLine(o fetch.Offer) string {
	l := fmt.Sprintf("%s %s %s alpine %s %d bytes, %s", o.Version, o.Channel, o.Severity, o.Alpine, o.Size, o.Status)
	if len(o.Advisories) > 0 {
		l += ", advisories " + strings.Join(o.Advisories, " ")
	}
	if o.Step != "" {
		l += ", through " + o.Step + " first"
	}
	if o.Reason != "" {
		l += " (" + o.Reason + ")"
	}
	// The release notes follow on the lines after, indented (A-2376).
	switch {
	case o.Notes != "":
		l += "\n  release notes:\n  " + strings.ReplaceAll(strings.TrimRight(o.Notes, "\n"), "\n", "\n  ")
	case o.NotesProblem != "":
		l += "\n  release notes: " + o.NotesProblem
	}
	return l
}

func indexText(ix *box.IndexState, now time.Time, problem string) string {
	if ix == nil {
		if problem != "" {
			return "unreadable: " + problem
		}
		return ""
	}
	expired := "no"
	if !now.Before(ix.Expires) {
		expired = "yes, by this clock"
	}
	t := fmt.Sprintf("version %d, issued %s, expires %s, expired %s, from %s", ix.Version, rfc(ix.Issued), rfc(ix.Expires), expired, ix.Source)
	if problem != "" {
		t += "; " + problem
	}
	return t
}

func lastDowntime(b *box.Status) string {
	for i := len(b.History) - 1; i >= 0; i-- {
		if d := b.History[i].Downtime(); d > 0 {
			return d.String()
		}
	}
	return ""
}

func trialText(b *box.Status) string {
	r := b.Trial
	var stages []string
	for _, st := range r.Stages {
		stages = append(stages, st.Name)
	}
	t := fmt.Sprintf("%s to %s, stages %s", r.FromVersion, r.ToVersion, strings.Join(stages, ", "))
	if r.Result != "" {
		t += ", " + r.Result
		if r.Reason != "" {
			t += ": " + r.Reason
		}
	}
	return t
}

// commitsSince is how many commits the running version has had since the config this version holds was
// cloned, which activating it would not carry: the running revision less the clone's. The running one, and
// a version with no config of its own, have none to count. The activation's preview lists them one by one.
func (s *Subsystem) commitsSince(e bootenv.BE) int64 {
	if s.o.Head == nil || e.Running || !e.HasConfig {
		return 0
	}
	return int64(max(0, s.o.Head()-e.ConfigRevision))
}

// View implements recon.ViewSource: the boot environments and the update history, from fw-update.
func (s *Subsystem) View(ctx context.Context, path string, query map[string]string) ([]map[string]any, error) {
	if s.inert() {
		return nil, fmt.Errorf("this daemon has no fw-update (--fw-update)")
	}
	sn := s.current(ctx)
	if sn.St == nil {
		return nil, fmt.Errorf("fw-update can't be read: %s", sn.Err)
	}
	b := sn.St
	out := []map[string]any{}
	switch path {
	case system.UpdateBEPath:
		for _, e := range b.Environments {
			if q := query["name"]; q != "" && q != e.Name {
				continue
			}
			out = append(out, map[string]any{
				"id": e.Name, "name": e.Name, "version": e.Version, "alpine-branch": e.Alpine, "kernel": e.Kernel,
				"state": e.State, "reason": e.Reason, "active": e.Running, "default": e.Default, "pinned": e.Pinned,
				"installed": rfc(e.Installed), "by": e.InstalledBy, "counter": int64(e.Counter), "schema": int64(e.Schema),
				"size": e.Used, "config-size": e.ConfigUsed, "frees": e.Frees, "config-revision": int64(e.ConfigRevision),
				"note": e.Note, "zfs": e.ZFS, "boot-menu": e.BootMenu, "commits-since": s.commitsSince(e),
			})
		}
		slices.SortStableFunc(out, func(a, c map[string]any) int { return strings.Compare(a["name"].(string), c["name"].(string)) })
	case system.UpdateHistoryPath:
		type item struct {
			at  time.Time
			row map[string]any
		}
		var items []item
		for i := len(b.History) - 1; i >= 0; i-- {
			r := b.History[i]
			stage := ""
			if n := len(r.Stages); n > 0 {
				stage = r.Stages[n-1].Name
			}
			checks := []string{}
			for _, c := range r.Checks {
				checks = append(checks, c.String())
			}
			down := ""
			if d := r.Downtime(); d > 0 {
				down = d.String()
			}
			items = append(items, item{r.Armed, map[string]any{
				"id": r.ID, "time": rfc(r.Armed), "from": r.FromVersion, "to": r.ToVersion, "by": r.By, "how": r.How, "source": r.Source,
				"result": r.Result, "reason": r.Reason, "stage-reached": stage, "checks": checks, "downtime": down, "preflight": rowLines(r.Preflight)}})
		}
		// The attempts that ended before they were armed are the core's. One that has a trial record
		// of its own, armed in its time, is that record.
		s.mu.Lock()
		s.loadFlow()
		own := slices.Clone(s.flow.History)
		s.mu.Unlock()
		for _, h := range own {
			dup := false
			for _, r := range b.History {
				if r.ToVersion == h.To && !r.Armed.Before(h.Time) && !r.Armed.After(h.Ended.Add(time.Minute)) {
					dup = true
				}
			}
			if dup {
				continue
			}
			items = append(items, item{h.Time, map[string]any{
				"id": h.ID, "time": rfc(h.Time), "from": h.From, "to": h.To, "by": h.By, "how": h.How, "source": h.Source,
				"result": h.Result, "reason": h.Reason, "stage-reached": h.Stage, "checks": []string{}, "downtime": "", "preflight": rowLines(h.Preflight)}})
		}
		slices.SortStableFunc(items, func(a, c item) int { return c.at.Compare(a.at) })
		for _, it := range items {
			if q := query["result"]; q != "" && q != it.row["result"] {
				continue
			}
			out = append(out, it.row)
		}
	}
	return out, nil
}

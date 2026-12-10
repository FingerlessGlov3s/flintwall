package commit

import (
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// The box-wide settings the engine itself reads from the running config at the moment they matter,
// so a change takes effect with the next commit, a lost session or a housekeeping pass: the daemon's
// flag is only the default for a row that is unset (A-1523).

func (e *Engine) settingString(field string) string {
	_, cfg := e.Running()
	if cfg == nil {
		return ""
	}
	if r, ok := cfg.Row(system.SettingsPath, schema.SingletonID); ok {
		return r.Get(field).Str()
	}
	return ""
}

// safeModeGrace is how long a lost session has before safe mode reverts.
func (e *Engine) safeModeGrace() time.Duration {
	if s := e.settingString("safe-mode-grace"); s != "" {
		if d, err := schema.ParseDuration(s); err == nil && d >= system.SafeModeGraceMin && d <= system.SafeModeGraceMax {
			return d
		}
	}
	return e.opts.SafeModeGrace
}

// candidateRetention is how long an untouched candidate is kept.
func (e *Engine) candidateRetention() time.Duration {
	if s := e.settingString("candidate-retention"); s != "" {
		if d, err := schema.ParseDuration(s); err == nil && d >= system.CandidateRetentionMin && d <= system.CandidateRetentionMax {
			return d
		}
	}
	return e.opts.CandidateRetention
}

// historyRetention is how much history is kept: a number of commits, or an age. Exactly one is set.
func (e *Engine) historyRetention() (commits int, age time.Duration) {
	if s := e.settingString("history-retention"); s != "" {
		if n, d, err := system.HistoryRetention(s); err == nil {
			return n, d
		}
	}
	return e.opts.HistoryRetention, 0
}

// historyKeepFrom is the oldest revision history-retention keeps: the last N commits, or the commits of
// the last age. A duration keeps at least the newest revision.
func (e *Engine) historyKeepFrom(head int) int {
	n, age := e.historyRetention()
	if age == 0 {
		return head - n + 1
	}
	revs := e.commits.Revisions() // newest first
	if !e.clockTrusted() {
		e.log.Warn("history retention by age is not applied while the clock is not synchronised")
		return e.commits.First()
	}
	cutoff := e.now().Add(-age)
	keep := head
	for _, r := range revs {
		rec, err := e.commits.Record(r)
		if err != nil || rec.Time.Before(cutoff) {
			break
		}
		keep = r
	}
	// A forward step of the clock holds the cut, and so does a pass that would take more than half of the
	// history at once, which says more about the clock than about the history.
	if !e.clk.AllowFrom("the history", len(revs)-(head-keep+1), len(revs), 10) {
		e.log.Error("history retention by age is held: the clock may be wrong, so nothing is removed by age")
		return e.commits.First()
	}
	return keep
}

// clockTrusted is whether the box's clock may decide what is deleted by age: not while the clock
// subsystem says it has not synchronised.
func (e *Engine) clockTrusted() bool { return !e.hasAlarm("clock-unsynced") }

// syncRetentionAlarm raises retention-held while the clock guard is refusing an age cut anywhere in the
// process (the audit log, the history, the DHCP forensic files, the connection log, the snapshots, and the log
// daemon's reports), and clears it when none is. The detail lists each place and why.
func (e *Engine) syncRetentionAlarm() {
	detail := retentionDetail(e.clk.Reasons(), e.clk.Notes(), e.clk.StoreNote())
	e.guardMu.Lock()
	same := detail == e.retentionAlarm
	e.retentionAlarm = detail
	e.guardMu.Unlock()
	if same {
		return
	}
	if detail == "" {
		e.clearAlarm("retention-held")
		return
	}
	e.raiseAlarm("retention-held", detail)
}

// retentionDetail is the retention-held alarm's text, or "" when nothing is refused or let through. The reason
// the guard's store could not be read or written is added only while a refusal is being counted, as that is
// when a count begun again (or lost at a restart) matters.
func retentionDetail(reasons, notes []string, storeNote string) string {
	detail := ""
	if len(reasons) > 0 {
		detail = "Records kept for a period are not being removed by age: " + strings.Join(reasons, "; ")
		if storeNote != "" {
			detail += ". " + storeNote
		}
	}
	if len(notes) > 0 {
		// A refusal that stood a week, or that an operator lifted, was let through: the cut was made, and
		// the alarm says so for a day rather than going quietly (A-3606).
		if detail != "" {
			detail += ". "
		}
		detail += "A refused age cut was let through: " + strings.Join(notes, "; ")
	}
	return detail
}

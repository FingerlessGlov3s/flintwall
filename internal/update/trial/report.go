package trial

import (
	"fmt"
	"strings"
)

// Boot is what the version booting now knows about the boot before it, for Assess.
type Boot struct {
	// Running is the dataset / is mounted from.
	Running string
	// TrialExists says whether the trial's boot environment is still there, and TrialState its mark.
	TrialExists bool
	TrialState  string
	// WatchdogReset is the proved timer's WDIOF_CARDRESET: yes, no, or unknown when the driver
	// can't tell or there's no proved timer.
	WatchdogReset string
	// Unclean is A-83's count: boots in a row that ended with no shutdown.
	Unclean int
}

// Outcome is what the old version says, and does, about a trial record it finds.
type Outcome struct {
	// None says there's nothing to report: no record, or it's this boot's own trial.
	None     bool
	Result   string
	Reason   string
	Severity string
}

// Assess reads a trial record on a boot that isn't that trial, and says what happened. A record
// with a result came from the trial itself. One without a result means the trial never got to
// write one, and the stages, the watchdog's own word and A-83's count say why, as best they can.
// The trial's boot environment being gone is said too, which the boot spike couldn't (M10's audit,
// item 24).
func Assess(r *Record, b Boot) Outcome {
	if r == nil {
		return Outcome{None: true}
	}
	if b.Running == r.Dataset && r.Result == "" {
		return Outcome{None: true}
	}
	o := Outcome{Result: r.Result, Reason: r.Reason, Severity: "error"}
	if r.Result == ResultCommitted {
		o.Severity = "info"
		if b.Running != r.Dataset {
			o.Severity = "warning"
			o.Reason = fmt.Sprintf("%s was committed, and this boot is %s: chosen at the menu, or %s no longer boots", r.ToVersion, b.Running, r.ToVersion)
		}
		return o
	}
	if r.Result == ResultCancelled {
		o.Severity = "info"
		return o
	}
	if r.Result != "" {
		o.Reason = fmt.Sprintf("the update to %s %s: %s", r.ToVersion, r.Result, r.Reason)
		return o
	}
	o.Result = ResultFailed
	last := r.Last()
	var why []string
	switch {
	case !b.TrialExists:
		why = append(why, fmt.Sprintf("its boot environment, %s, is gone", r.Dataset))
	case !r.Has(StageOSReached):
		why = append(why, "the trial never reached its operating system")
	default:
		why = append(why, "the trial restarted after reaching "+last.Name)
	}
	switch {
	case b.WatchdogReset == "yes":
		why = append(why, "the watchdog reset the box")
	case b.Unclean > 0 && b.WatchdogReset == "no":
		why = append(why, "the box restarted with no shutdown and the watchdog says it didn't reset it: power was lost, or the box was reset by hand")
	case b.Unclean > 0:
		why = append(why, "the box restarted with no shutdown: a hang the watchdog reset, a panic, or power lost")
	case !r.Has(StageOSReached):
		why = append(why, "it stopped before the OS could record anything: a panic or a hang in the kernel or early boot, reset by panic=10 or the watchdog, or the firmware or boot menu not booting it")
	}
	o.Reason = fmt.Sprintf("the update to %s didn't commit, and %s is running again: %s. The last stage reached was %s", r.ToVersion, b.Running, strings.Join(why, "; "), stageOr(last))
	return o
}

func stageOr(s Stage) string {
	if s.Name == "" {
		return "none"
	}
	if s.Detail != "" {
		return s.Name + " (" + s.Detail + ")"
	}
	return s.Name
}

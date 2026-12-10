package box

import (
	"context"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/trial"
)

// A-2660: arming on an encrypted root makes the trial confirm=manual, whatever confirm says, and
// the note, the record and its history row all say so.
func TestEncryptedRootForcesManualConfirm(t *testing.T) {
	run := func(t *testing.T, encrypted bool, confirm string) (*rig, *trial.Record) {
		r := newRig(t)
		if encrypted {
			if err := r.z.Set(bootenv.Root, map[string]string{"encryption": "aes-256-gcm"}); err != nil {
				t.Fatal(err)
			}
		}
		s := trial.Defaults
		s.Confirm, s.ConfirmTimeout = confirm, 0
		if _, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{By: "admin", How: "file", NoReboot: true, Settings: s}); err != nil {
			t.Fatal(err)
		}
		rec, err := r.u.store().Load()
		if err != nil {
			t.Fatal(err)
		}
		return r, rec
	}
	// Control: an unencrypted root keeps what confirm says, and says nothing.
	r, rec := run(t, false, "auto")
	if rec.Settings.Confirm != "auto" || r.u.ArmNote != "" || strings.Contains(rec.Last().Detail, "encrypted") {
		t.Errorf("unencrypted: confirm %q, note %q, stage %+v", rec.Settings.Confirm, r.u.ArmNote, rec.Last())
	}
	// Encrypted, confirm=auto: forced, and said.
	r, rec = run(t, true, "auto")
	if rec.Settings.Confirm != "manual" || rec.Settings.ConfirmTimeout <= 0 {
		t.Errorf("encrypted: confirm %q timeout %v", rec.Settings.Confirm, rec.Settings.ConfirmTimeout)
	}
	if r.u.ArmNote != ConfirmForcedNote || rec.Last().Name != trial.StageArmed || !strings.Contains(rec.Last().Detail, "encrypted") {
		t.Errorf("encrypted: note %q, stage %+v", r.u.ArmNote, rec.Last())
	}
	found := false
	for _, p := range rec.Preflight {
		found = found || p.Name == "confirm" && strings.Contains(p.Value, "encrypted")
	}
	if !found {
		t.Errorf("the record's preflight rows don't say it: %+v", rec.Preflight)
	}
	// The trial then waits for keep and does not commit by itself, however well the checks pass.
	r.fw.AddToOrder = true
	r.boot("fw-1.1.0", r.fw.Boot())
	d, _, err := r.runTrial(t, fakeProbe{read: healthyFor})
	if err != nil || d.Action == trial.ActCommit || !strings.Contains(d.Reason, "nobody said keep") {
		t.Errorf("forced manual: %+v %v", d, err)
	}
	// Encrypted and already manual: nothing was forced, so nothing is said.
	r, _ = run(t, true, "manual")
	if r.u.ArmNote != "" {
		t.Errorf("already manual: note %q", r.u.ArmNote)
	}
}

// A-2661: manual-confirm-timeout runs from the checks that count under health-strictness. An
// uncounted check that never passes does not hold the trial, and a counted check that fails again
// starts the clock over.
func TestManualConfirmClockRunsFromCountedChecks(t *testing.T) {
	arm := func(t *testing.T, strictness string) *rig {
		r := newRig(t)
		r.core.addons = map[string]string{"keys": "running"}
		s := trial.Defaults
		s.Strictness, s.Confirm, s.IncludeAddons, s.Timeout = strictness, "manual", true, 2*time.Hour
		if _, err := r.u.Install(context.Background(), r.release(t, "1.1.0", 2), Options{By: "admin", How: "file", NoReboot: true, Settings: s}); err != nil {
			t.Fatal(err)
		}
		r.fw.AddToOrder = true
		r.boot("fw-1.1.0", r.fw.Boot())
		return r
	}
	// addonNever: the addon that was running never comes back, so its check never passes.
	addonNever := func(b trial.Before) trial.Readings {
		x := healthyFor(b)
		for _, it := range b.Up {
			if it.Kind == "addon" {
				x.Items[it.String()] = "stopped"
			}
		}
		return x
	}
	// A cancelled context ends a trial that would run for ever, so a failure is a result, not a hang.
	run := func(r *rig, p fakeProbe) (trial.Decision, error, time.Duration) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		start := r.clock
		d, err := r.u.Trial(ctx, &fakeWD{}, p, func(x time.Duration) {
			r.clock = r.clock.Add(x)
			if r.clock.Sub(start) > 3*time.Hour {
				cancel()
			}
		})
		return d, err, r.clock.Sub(start)
	}

	r := arm(t, "core")
	d, err, took := run(r, fakeProbe{read: addonNever})
	if err != nil || d.Action != trial.ActFail || !strings.Contains(d.Reason, "nobody said keep") {
		t.Fatalf("core strictness, an uncounted check that never passes: %+v %v after %s", d, err, took)
	}
	if took < 15*time.Minute || took > 16*time.Minute {
		t.Errorf("the clock ran %s, wanted about the 15m manual-confirm-timeout", took)
	}
	// Control: the same readings with every check counted fail the trial on the check, not on the clock.
	r = arm(t, "full")
	d, err, _ = run(r, fakeProbe{read: addonNever})
	if err != nil || d.Action != trial.ActFail || strings.Contains(d.Reason, "nobody said keep") || !strings.Contains(d.Reason, "keys") {
		t.Errorf("full strictness: %+v %v", d, err)
	}
	// A counted check that fails again starts the clock over: one round at 10 minutes with the
	// datasets not mounted, so the trial fails 10 + 15 minutes after it began checking.
	r = arm(t, "core")
	t0 := r.clock
	flapped := false
	flap := func(b trial.Before) trial.Readings {
		x := addonNever(b)
		if el := r.clock.Sub(t0); !flapped && el >= 10*time.Minute {
			flapped = true
			x.Mounted["/config"] = false
		}
		return x
	}
	d, err, took = run(r, fakeProbe{read: flap})
	if err != nil || d.Action != trial.ActFail || !strings.Contains(d.Reason, "nobody said keep") {
		t.Fatalf("a counted check failing again: %+v %v", d, err)
	}
	if took < 25*time.Minute || took > 26*time.Minute {
		t.Errorf("the clock ran %s, wanted about 10m + 15m after a counted check failed again", took)
	}
}

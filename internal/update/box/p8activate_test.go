package box

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
	"flintwall.org/flintwall/internal/update/preflight"
)

// An activation through a trial reads the pool as install does. On a degraded mirror the
// acknowledgement travels into the record, so the trial accepts the pool as it is; without it the
// activation is refused naming degraded-pool. The controls are the healthy pool (nothing asked, the
// record says not degraded) and an acknowledgement given on a healthy pool (no effect).
func TestActivateThroughATrialReadsThePool(t *testing.T) {
	cases := []struct {
		pool    string
		acks    []string
		refused bool
		degraded bool
	}{
		{"ONLINE", nil, false, false},
		{"ONLINE", []string{preflight.AckDegraded}, false, false},
		{"DEGRADED", []string{preflight.AckDegraded}, false, true},
		{"DEGRADED", nil, true, false},
		{"FAULTED", []string{preflight.AckDegraded}, true, false},
	}
	for _, c := range cases {
		r := newRig(t)
		ctx := context.Background()
		if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{NoReboot: true}); err != nil {
			t.Fatal(err)
		}
		r.fw.AddToOrder = true
		r.boot("fw-1.1.0", r.fw.Boot())
		if d, _, err := r.runTrial(t, fakeProbe{read: healthyFor}); err != nil || d.Action != "commit" {
			t.Fatalf("%+v %v", d, err)
		}
		r.sys.facts.PoolState = c.pool
		err := r.u.Activate(ctx, "fw-1.0.0", true, Options{NoReboot: true, Acks: c.acks})
		var ref *Refusal
		if c.refused {
			if !errors.As(err, &ref) || !strings.Contains(err.Error(), "pool") {
				t.Errorf("%s %v: %v", c.pool, c.acks, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s %v: %v", c.pool, c.acks, err)
			continue
		}
		rec, lerr := r.u.store().Load()
		if lerr != nil || rec.Before.PoolDegraded != c.degraded {
			t.Errorf("%s %v: record pool-degraded=%v (%v), want %v", c.pool, c.acks, rec.Before.PoolDegraded, lerr, c.degraded)
		}
	}
}

// A trial menu left armed after the trial's report closed its record and removed the
// preparation (its reset failed on an ESP, or the disk was out) is put back at the next boot and by a
// cancel, though nothing names it. The control is a menu that is not armed, which is left alone.
func TestATrialMenuWithNoRecordAndNoPreparationIsPutBack(t *testing.T) {
	for _, via := range []string{"report", "cancel"} {
		r := newRig(t)
		ctx := context.Background()
		if _, err := r.u.Install(ctx, r.release(t, "1.1.0", 2), Options{Prepare: true}); err != nil {
			t.Fatal(err)
		}
		line := func() string {
			b, err := os.ReadFile(filepath.Join(r.sys.esp, filepath.FromSlash(efi.TrialFile)))
			if err != nil {
				return ""
			}
			l, _ := efi.Cmdline(b)
			return l
		}
		if _, err := r.u.writeTrialMenus(bootenv.Dataset("fw-1.1.0"), "", "", 120); err != nil {
			t.Fatal(err)
		}
		if err := r.u.savePrepared(nil); err != nil {
			t.Fatal(err)
		}
		if p, _ := r.u.loadPrepared(); p != nil || !efi.IsTrialCmdline(line()) {
			t.Fatalf("%s: control: the stray state was not made (prepared %v, armed %v)", via, p, efi.IsTrialCmdline(line()))
		}
		if via == "report" {
			if _, err := r.u.BootReport(ctx); err != nil {
				t.Fatal(err)
			}
		} else if err := r.u.Cancel(); err != nil {
			t.Fatal(err)
		}
		if efi.IsTrialCmdline(line()) {
			t.Errorf("%s: TRIAL.EFI still holds the trial's line with no record and no preparation", via)
		}
	}
}

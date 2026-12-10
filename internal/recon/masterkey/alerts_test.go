package masterkey

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"flintwall.org/flintwall/internal/masterkey"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

func kinds(st masterkey.Status) map[string]string {
	out := map[string]string{}
	for _, a := range alertsFor(st) {
		out[a.Kind] = a.Detail
	}
	return out
}

// A-1332: a key sealed to a TPM with no recovery key has a standing alarm that says how to make
// one and to keep it away from the box. The controls: a recovery key made, and a key file (which
// moves with the disks, so it is its own recovery path), raise nothing.
func TestNoRecoveryKeyAlarm(t *testing.T) {
	got := kinds(masterkey.Status{Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone})
	d, ok := got[NoRecoveryKeyAlarm]
	if !ok {
		t.Fatalf("a TPM-sealed key with no recovery key raised nothing: %v", got)
	}
	for _, want := range []string{"new-recovery-key", "away from this box"} {
		if !strings.Contains(d, want) {
			t.Errorf("detail lacks %q: %s", want, d)
		}
	}
	if _, ok := got["master-key-locked"]; ok {
		t.Error("an unlocked key raised master-key-locked")
	}
	for name, st := range map[string]masterkey.Status{
		"recovery key made": {Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone, Recovery: true},
		"key file":          {Mode: masterkey.ModeFile},
	} {
		if got := kinds(st); len(got) != 0 {
			t.Errorf("%s (the control): %v", name, got)
		}
	}
	// Locked, with a sealed key and no recovery key: both alarms, the second saying it is too late here.
	got = kinds(masterkey.Status{Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone, Locked: true, Reason: "the TPM won't unseal"})
	if got["master-key-locked"] == "" || !strings.Contains(got[NoRecoveryKeyAlarm], "cannot be unlocked here") {
		t.Errorf("locked with no recovery key: %v", got)
	}
	// Locked and recoverable: only the locked alarm.
	got = kinds(masterkey.Status{Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone, Locked: true, Reason: "x", Recovery: true})
	if _, ok := got[NoRecoveryKeyAlarm]; ok || got["master-key-locked"] == "" {
		t.Errorf("locked with a recovery key: %v", got)
	}
}

// A-1332: through the engine, the alarm is raised as a subsystem's and clears once a recovery key
// exists, with no list of kinds to keep.
func TestNoRecoveryKeyAlarmClears(t *testing.T) {
	var recovery atomic.Bool
	s := &Subsystem{status: func() masterkey.Status {
		return masterkey.Status{Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone, Recovery: recovery.Load()}
	}}
	b := testbox.NewWith(t, testbox.With{Subsystems: []recon.Subsystem{s}, Objects: []*schema.Object{&system.MasterKey}})
	has := func(kind string) bool {
		for _, a := range b.Engine.Alarms() {
			if a.Kind == kind {
				return true
			}
		}
		return false
	}
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if !has(NoRecoveryKeyAlarm) {
		t.Fatalf("no alarm: %v", b.Engine.Alarms())
	}
	b.Restart() // still the subsystem's after a restart
	recovery.Store(true)
	if _, err := b.Engine.Reconcile(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if has(NoRecoveryKeyAlarm) {
		t.Errorf("the alarm stayed after a recovery key was made: %v", b.Engine.Alarms())
	}
}

// F-4: a key file others can read raises master-key-exposed and names the file. Control: none exposed
// raises nothing. The key is still in use, so the alarm is not a lock.
func TestExposedKeyFileAlarm(t *testing.T) {
	got := kinds(masterkey.Status{Mode: masterkey.ModeFile, Exposed: []string{masterkey.KeyFileName}})
	d, ok := got["master-key-exposed"]
	if !ok || !strings.Contains(d, masterkey.KeyFileName) {
		t.Fatalf("an exposed key file raised %v", got)
	}
	if _, locked := got["master-key-locked"]; locked {
		t.Error("an exposed key was reported locked")
	}
	if _, ok := kinds(masterkey.Status{Mode: masterkey.ModeFile})["master-key-exposed"]; ok {
		t.Error("control: a key nobody else can read raised the alarm")
	}
}

// A-2264: a TPM refused for naming its storage root key otherwise raises its own alarm beside the
// locked one. The control is the same box with the name recorded and nothing refused.
func TestTPMChangedAlarm(t *testing.T) {
	got := kinds(masterkey.Status{Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone, Locked: true, Reason: "x", Recovery: true, TPMIdentity: "changed"})
	if got[TPMChangedAlarm] == "" || got["master-key-locked"] == "" {
		t.Fatalf("a refused TPM: %v", got)
	}
	if !strings.Contains(got[TPMChangedAlarm], "recover") {
		t.Errorf("the detail doesn't say how to go on: %s", got[TPMChangedAlarm])
	}
	if got := kinds(masterkey.Status{Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone, Recovery: true, TPMIdentity: "recorded"}); len(got) != 0 {
		t.Errorf("the control: %v", got)
	}
}

// A key file on a box whose TPM is usable is an alarm that says how to move it. Controls: a key file
// with no TPM, and a sealed key, raise nothing of the kind.
func TestFileWithTPMAlarm(t *testing.T) {
	got := kinds(masterkey.Status{Mode: masterkey.ModeFile, TPMPresent: true})
	if !strings.Contains(got[FileWithTPMAlarm], "seal-to-tpm") {
		t.Fatalf("a key file with a TPM present: %v", got)
	}
	for name, st := range map[string]masterkey.Status{
		"no TPM":     {Mode: masterkey.ModeFile},
		"sealed key": {Mode: masterkey.ModeTPM, Policy: masterkey.PolicyNone, Recovery: true, TPMPresent: true},
	} {
		if _, ok := kinds(st)[FileWithTPMAlarm]; ok {
			t.Errorf("%s (the control) raised it", name)
		}
	}
}

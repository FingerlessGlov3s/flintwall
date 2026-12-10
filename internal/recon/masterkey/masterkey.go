// Package masterkey applies /system/master-key: the TPM policy the master key is sealed under,
// its status, the recovery key and recover (D-14, A-500).
package masterkey

import (
	"context"
	"errors"
	"strings"

	"flintwall.org/flintwall/internal/masterkey"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// Subsystem is the master key's reconciler.
type Subsystem struct {
	k *masterkey.Keeper
	// status reads the keeper's status; tests replace it.
	status func() masterkey.Status
	// stores are the secret stores the key opens, so a recovered key is checked against what's on
	// disk before it's sealed.
	stores []*store.Secrets
}

// New returns the subsystem.
func New(k *masterkey.Keeper, stores ...*store.Secrets) *Subsystem {
	return &Subsystem{k: k, stores: stores, status: k.Status}
}

// State is the policy the key is sealed under, or empty when there's nothing to seal: a key
// file, or a locked key.
type State struct {
	Policy string
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "master-key" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem. On a box that keeps a key file, or whose key is locked,
// nothing is wanted: the setting waits for a TPM, and an alert says so.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	st := s.status()
	if st.Mode != masterkey.ModeTPM || st.Locked {
		return State{}, nil
	}
	p := masterkey.PolicyNone
	if rows := e.Rows(system.MasterKeyPath); len(rows) > 0 && rows[0].Get("tpm-policy").Str() != "" {
		p = rows[0].Get("tpm-policy").Str()
	}
	return State{Policy: p}, nil
}

// Actual implements recon.Subsystem: the policy master.tpm has.
func (s *Subsystem) Actual(context.Context) (recon.State, error) {
	st := s.status()
	if st.Mode != masterkey.ModeTPM || st.Locked {
		return State{}, nil
	}
	return State{Policy: st.Policy}, nil
}

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	if d.Policy == "" {
		return nil
	}
	if actual != nil && actual.(State) == d {
		return nil
	}
	from := "unknown"
	if actual != nil {
		from = actual.(State).Policy
	}
	return []recon.Op{{Kind: "reseal", Object: "master key", Detail: "TPM policy " + from + " to " + d.Policy, Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem: seal the key again, which checks the new blob unseals
// before it replaces the old one.
func (s *Subsystem) Apply(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if err := s.k.Reseal(op.Data.(State).Policy); err != nil {
			return err
		}
	}
	return nil
}

// Verify implements recon.Subsystem, from master.tpm.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	a, _ := s.Actual(ctx)
	if d.Policy != "" && a.(State).Policy != d.Policy {
		return []recon.Drift{{Object: "master key", Field: "tpm-policy", Want: d.Policy, Got: a.(State).Policy, MustHold: true}}
	}
	return nil
}

// TPMChangedAlarm is raised while a TPM that names its storage root key otherwise than the name kept
// beside the sealed key has been refused (A-2264).
const TPMChangedAlarm = "master-key-tpm-changed"

// FileWithTPMAlarm is raised while the key is a file on a box whose TPM is usable.
const FileWithTPMAlarm = "master-key-file-with-tpm"

// NoRecoveryKeyAlarm is the standing alarm of a sealed key with no recovery key.
const NoRecoveryKeyAlarm = "master-key-no-recovery-key"

// Alerts implements recon.Alerter: a locked key is an alarm until recovered, and a key sealed to a
// TPM with no recovery key is one until a recovery key is made, as a lost TPM, or disks moved to
// another machine, would lose every secret (A-1332).
func (s *Subsystem) Alerts(context.Context, recon.State) []recon.Alert { return alertsFor(s.status()) }

func alertsFor(st masterkey.Status) []recon.Alert {
	var out []recon.Alert
	if len(st.Exposed) > 0 {
		out = append(out, recon.Alert{Kind: "master-key-exposed", Detail: strings.Join(st.Exposed, ", ") + " in the master key directory can be read by someone other than root: make it mode 0600 and root's. The key is still in use"})
	}
	if st.Locked {
		out = append(out, recon.Alert{Kind: "master-key-locked", Detail: st.Reason})
	}
	if st.TPMIdentity == "changed" {
		out = append(out, recon.Alert{Kind: TPMChangedAlarm, Detail: "a TPM answered with a storage root key other than the one the master key was sealed under, and was refused. This is what new hardware, a cleared TPM, or something answering for the TPM on its bus looks like. If it is expected, unlock the key with /system/master-key recover and the recovery key; if not, the box has been tampered with"})
	}
	if st.Mode == masterkey.ModeFile && st.TPMPresent && !st.Locked {
		out = append(out, recon.Alert{Kind: FileWithTPMAlarm, Detail: "the master key is kept in a file, though this box has a TPM that can hold it, so anyone who copies the disks can read every secret. Run /system/master-key seal-to-tpm to move it into the TPM, then make a recovery key"})
	}
	if st.Mode != masterkey.ModeTPM || st.Recovery {
		return out
	}
	switch {
	case !st.Locked:
		out = append(out, recon.Alert{Kind: NoRecoveryKeyAlarm, Detail: "the master key is sealed to this TPM and has no recovery key: if the TPM is lost, or the disks move to another machine, every secret is lost. Run /system/master-key new-recovery-key, and store the key it shows (once) away from this box, such as in a password manager or on paper in a safe"})
	case st.Policy != "":
		// Locked, and a sealed key is there: a recovery key can no longer be made from here.
		out = append(out, recon.Alert{Kind: NoRecoveryKeyAlarm, Detail: "the master key is locked and this box has no recovery key, so it cannot be unlocked here: the TPM it was sealed to must come back, or the secrets must be entered again. On a box that unlocks, make a recovery key with /system/master-key new-recovery-key and store it away from the box"})
	}
	return out
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{system.MasterKeyPath} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(context.Context, schema.EffRow) (map[string]any, error) {
	st := s.status()
	out := map[string]any{"mode": st.Mode, "state": "unlocked", "tpm-present": st.TPMPresent, "recovery-key": st.Recovery}
	if st.Locked {
		out["state"], out["locked-reason"] = "locked", st.Reason
	}
	if st.Policy != "" {
		out["tpm-policy-actual"] = st.Policy
	}
	if st.TPMIdentity != "" {
		out["tpm-identity"] = st.TPMIdentity
	}
	if st.Recovery {
		out["recovery-key-created"] = st.RecoveryCreated.Format("2006-01-02T15:04:05Z")
		out["recovery-key-id"] = st.RecoveryID
	}
	return out, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.MasterKeyPath} }

// refusal says whose fault the keeper's refusal is: a recovery key that is wrong is the argument's, and
// a key that is locked, or kept in a file, or on a box with no TPM, is the state of the box. Anything
// else is a fault of the box.
func refusal(err error) error {
	var r *masterkey.Refusal
	if !errors.As(err, &r) {
		return err
	}
	if r.Arg != "" {
		return recon.BadArg(r.Arg, "E-MASTERKEY-1", "%s", r.Msg)
	}
	return recon.Refused("E-MASTERKEY-2", "%s", r.Msg)
}

// Action implements recon.ActionSource. The engine has already asked for backup-secrets.
func (s *Subsystem) Action(ctx context.Context, path, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	switch name {
	case "new-recovery-key":
		text, err := s.k.NewRecoveryKey()
		if err != nil {
			return nil, refusal(err)
		}
		st := s.status()
		return map[string]any{"recovery-key": text, "recovery-key-id": st.RecoveryID,
			"note": "This is the only time it's shown. Store it away from the box: with it, the master key can be recovered on new hardware, and any older recovery key no longer works."}, nil
	case "seal-to-tpm":
		if err := s.k.SealToTPM(); err != nil {
			return nil, refusal(err)
		}
		// The policy setting applies to the new sealed key, and the missing recovery key is now an alarm.
		if env := recon.ActionEnvFrom(ctx); env != nil && env.Reconcile != nil {
			if err := env.Reconcile(ctx, "master key sealed to the TPM"); err != nil {
				return map[string]any{"sealed": true, "reconcile": err.Error()}, nil
			}
		}
		return map[string]any{"sealed": true, "mode": s.status().Mode,
			"note": "The key is in the TPM and the key file is gone. Make a recovery key now with new-recovery-key: until then a lost TPM loses every secret."}, nil
	case "recover":
		text, _ := args["recovery-key"].(string)
		err := s.k.Recover(text, func(key []byte) bool {
			for _, st := range s.stores {
				if !st.Opens(key) {
					return false
				}
			}
			return true
		})
		if err != nil {
			return nil, refusal(err)
		}
		// What couldn't be applied without secrets can be now.
		if env := recon.ActionEnvFrom(ctx); env != nil && env.Reconcile != nil {
			if err := env.Reconcile(ctx, "master key recovered"); err != nil {
				return map[string]any{"recovered": true, "reconcile": err.Error()}, nil
			}
		}
		return map[string]any{"recovered": true, "mode": s.status().Mode}, nil
	}
	return nil, errors.New("no action " + name)
}

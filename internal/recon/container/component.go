package container

import (
	"context"
	"fmt"
	"slices"
	"time"

	"flintwall.org/flintwall/internal/container/component"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// choose is the version to run: the one update or rollback chose while it fits the control plane,
// and otherwise the newest that fits.
func (s *Subsystem) choose(installed []component.Index) (component.Index, bool) {
	pref := ""
	if inst, ok := s.o.OS.(Installer); ok {
		pref = inst.Preferred()
	}
	return component.Choose(installed, s.o.Core, pref)
}

// verifier is what a bundle's index must be signed by: the image's component keys. At merge it
// becomes M9's trust store, through the same interface (A-690).
func (s *Subsystem) verifier() component.Verifier {
	if s.o.Verifier != nil {
		return s.o.Verifier
	}
	var keys []component.PublicKey
	if s.o.Keys != nil {
		keys = s.o.Keys()
	}
	return component.Minisign(keys)
}

// switchTimeout bounds how long update and rollback wait for the containers to stop and the manager
// to come back on the other version.
const switchTimeout = 5 * time.Minute

// switchTo runs reconcile passes until the chosen version is mounted and its manager runs. With the
// component disabled or no container enabled there's nothing running to move, and the next start
// takes the chosen version.
func (s *Subsystem) switchTo(ctx context.Context, env *recon.ActionEnv, version string) error {
	if !s.o.OS.ManagerRunning() && s.o.OS.Mounted() == "" {
		return nil
	}
	if env == nil || env.Reconcile == nil {
		return fmt.Errorf("nothing to reconcile with")
	}
	sleep := s.sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	deadline := s.now().Add(switchTimeout)
	for {
		// A pass that fails is tried again until the deadline: on the lab the first pass met the old
		// version's mount still busy (shims ending as their containers stopped), and the whole
		// update was given up on that.
		err := env.Reconcile(ctx, "component "+version)
		if err == nil && s.o.OS.Mounted() == version && s.o.OS.ManagerRunning() {
			return nil
		}
		if !s.now().Before(deadline) {
			if err != nil {
				return err
			}
			return fmt.Errorf("component %s isn't running after %s", version, switchTimeout)
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		sleep(time.Second)
	}
}

func (s *Subsystem) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// updateComponent installs a newer version beside the running one, moves every container onto it,
// and keeps the old until component-keep. A version that isn't newer is removed again and refused,
// and one that doesn't come up is removed after the old is running again.
func (s *Subsystem) updateComponent(ctx context.Context, env *recon.ActionEnv, inst Installer, row *schema.EffRow, file string) (map[string]any, error) {
	old, ok := s.choose(s.o.OS.Installed())
	if !ok {
		return nil, recon.Refused("E-CT-94", "no component fits this control plane to update: use install")
	}
	recon.Report(ctx, 0, 3, "steps", "verifying and installing the new version")
	ix, err := inst.Install(file, s.verifier(), s.o.Core)
	if err != nil {
		return nil, err
	}
	if component.Compare(ix.Version, old.Version) <= 0 {
		inst.RemoveVersion(ix.Version)
		return nil, recon.Refused("E-CT-95", "component %s isn't newer than %s: rollback returns to a kept version", ix.Version, old.Version)
	}
	if err := inst.SetPreferred(ix.Version); err != nil {
		inst.RemoveVersion(ix.Version)
		return nil, err
	}
	recon.Report(ctx, 1, 3, "steps", "moving the containers to "+ix.Version)
	if err := s.switchTo(ctx, env, ix.Version); err != nil {
		// A failed update keeps the old version running.
		inst.SetPreferred(old.Version)
		if berr := s.switchTo(context.WithoutCancel(ctx), env, old.Version); berr != nil {
			return nil, fmt.Errorf("component %s: %v, and %s didn't come back: %v", ix.Version, err, old.Version, berr)
		}
		inst.RemoveVersion(ix.Version)
		return nil, fmt.Errorf("component %s: %w; %s kept running", ix.Version, err, old.Version)
	}
	keep := int64(1)
	if row != nil {
		keep = row.Get("component-keep").Int()
	} else if r, ok := settingsFrom(env); ok {
		// An action on the whole path has no row (A-2520): the setting is read from the running config, as
		// it was ignored before and the default kept one version whatever component-keep said.
		keep = ct.Get(ct.SettingsPath, r, "component-keep").Int()
	}
	recon.Report(ctx, 2, 3, "steps", "removing the versions past component-keep")
	removed := s.prune(inst, ix.Version, int(keep))
	return map[string]any{"component-version": ix.Version, "component-signature": ix.SignedBy, "previous-version": old.Version, "removed": removed}, nil
}

// prune removes versions beyond component-keep, oldest first, never the current one.
func (s *Subsystem) prune(inst Installer, current string, keep int) []string {
	var others []component.Index
	for _, ix := range s.o.OS.Installed() {
		if ix.Version != current {
			others = append(others, ix)
		}
	}
	slices.SortFunc(others, func(a, b component.Index) int { return component.Compare(b.Version, a.Version) })
	removed := []string{}
	for i, ix := range others {
		if i < keep {
			continue
		}
		if err := inst.RemoveVersion(ix.Version); err == nil {
			removed = append(removed, ix.Version)
		}
	}
	return removed
}

// rollbackComponent returns to the newest kept version older than the running one that fits the
// control plane. The newer one stays installed until the next update prunes it, and the choice
// holds across restarts, as it's kept on the state dataset.
func (s *Subsystem) rollbackComponent(ctx context.Context, env *recon.ActionEnv, inst Installer) (map[string]any, error) {
	installed := s.o.OS.Installed()
	cur, ok := s.choose(installed)
	if !ok {
		return nil, recon.Refused("E-CT-96", "no component fits this control plane")
	}
	var to *component.Index
	for i, ix := range installed {
		if ix.Fits(s.o.Core) && component.Compare(ix.Version, cur.Version) < 0 && (to == nil || component.Compare(ix.Version, to.Version) > 0) {
			to = &installed[i]
		}
	}
	if to == nil {
		return nil, recon.Refused("E-CT-97", "no kept version older than %s fits this control plane", cur.Version)
	}
	if err := inst.SetPreferred(to.Version); err != nil {
		return nil, err
	}
	recon.Report(ctx, 0, 1, "steps", "moving the containers back to "+to.Version)
	if err := s.switchTo(ctx, env, to.Version); err != nil {
		inst.SetPreferred(cur.Version)
		if berr := s.switchTo(context.WithoutCancel(ctx), env, cur.Version); berr != nil {
			return nil, fmt.Errorf("component %s: %v, and %s didn't come back: %v", to.Version, err, cur.Version, berr)
		}
		return nil, fmt.Errorf("component %s: %w; %s kept running", to.Version, err, cur.Version)
	}
	return map[string]any{"component-version": to.Version, "previous-version": cur.Version}, nil
}

// settingsFrom is the running config's /container/settings row, for an action that gets no row.
func settingsFrom(env *recon.ActionEnv) (schema.Row, bool) {
	if env == nil || env.Running == nil {
		return schema.Row{}, false
	}
	return env.Running().Config.Row(ct.SettingsPath, schema.SingletonID)
}

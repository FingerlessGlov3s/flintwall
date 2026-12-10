package box

import (
	"fmt"
	"os"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/release"
)

// belowFloor decides whether this install or activation goes below the security floor with the
// console's confirmation (A-810). It returns the override to record, or nil when nothing goes
// below the floor, or when -below-floor wasn't asked, in which case preflight refuses. A floor
// that can't be read is preflight's to refuse, so no confirmation is asked for one.
func (u *Updater) belowFloor(version string, o Options, what string) (*Override, error) {
	floor, err := u.P.Floor()
	if err != nil || floor == "" || release.CompareVersions(version, floor) >= 0 {
		if o.BelowFloor && err == nil {
			u.logf("%s isn't below the security floor (%s): -below-floor isn't needed", version, orNone(floor))
		}
		return nil, nil
	}
	if !o.BelowFloor {
		return nil, nil
	}
	if u.Console == nil {
		return nil, ErrNoConsole
	}
	tty, err := u.Console.Confirm(fmt.Sprintf("%s of %s", what, version))
	if err != nil {
		return nil, err
	}
	return &Override{Time: u.Now().UTC(), What: what, Version: version, Floor: floor, Console: tty,
		By: firstNonEmpty(o.By, os.Getenv("FLINTWALL_SHELL_FOR"))}, nil
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// recordOverride keeps the override on the state dataset and raises it as an alarm, so going
// below the floor is never silent. If it can't be recorded, nothing goes ahead.
func (u *Updater) recordOverride(o *Override) error {
	if err := u.P.RecordOverride(*o); err != nil {
		return fmt.Errorf("going below the security floor can't be recorded, so it doesn't go ahead: %w", err)
	}
	by := ""
	if o.By != "" {
		by = " by " + o.By
	}
	u.logf("%s of %s below the security floor %s, confirmed at %s%s", o.What, o.Version, o.Floor, o.Console, by)
	return u.P.Raise(Alarm{Kind: "update-below-floor", Severity: "warning", Time: o.Time,
		Detail: fmt.Sprintf("%s of %s, below the security floor %s, confirmed at the local console (%s)%s", o.What, o.Version, o.Floor, o.Console, by)})
}

// seedFloor raises the floor to the running image's own, at every boot, so a box installed from an
// image carries that image's floor before its first update, and a floor never rests on an update
// having committed. A trial's boot isn't counted: its version raises the floor when it commits.
func (u *Updater) seedFloor(running string) {
	if st, _ := u.ZFS.Get(running, bootenv.PropTrial); st == bootenv.Pending {
		return
	}
	img, err := u.P.Image()
	if err != nil {
		return
	}
	if err := u.P.RaiseFloor(img.Fields["security-floor"]); err != nil {
		u.logf("the security floor: %v", err)
		_ = u.P.Raise(Alarm{Kind: "update-floor", Severity: "error", Time: u.Now().UTC(),
			Detail: "the security floor can't be kept, so every install and activation is refused until it's fixed: " + err.Error()})
	}
}

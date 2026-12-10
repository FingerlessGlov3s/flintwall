// Package preflight decides whether an update may go ahead, before anything changes
// (09-updates.md, "Preflight"). Each check is a row with pass, warn or fail, the value read and
// the threshold, so a refusal says exactly why, and a warning that needs acknowledging says what.
//
// It's pure: fw-update reads the facts, and this decides, so every check fails alone in a test.
package preflight

import (
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/update/release"
)

// Statuses.
const (
	Pass = "pass"
	Warn = "warn"
	Fail = "fail"
)

// Row is one check.
type Row struct {
	Name      string `json:"name"`
	Status    string `json:"status"`
	Value     string `json:"value"`
	Threshold string `json:"threshold"`
	// Code is the refusal's code for a failure, E-UPDATE-*.
	Code string `json:"code,omitempty"`
	// Ack names what an operator must acknowledge for a warning to let the update go ahead.
	Ack string `json:"ack,omitempty"`
}

// ESP is one disk's ESP.
type ESP struct {
	Device   string
	Whole    bool  // there, FAT, with the menu on it
	Free     int64 // bytes free
	TrialNow int64 // bytes the old TRIAL.EFI takes, which the new one replaces
	// Offline is the state the pool gives this ESP's disk when it is not ONLINE (UNAVAIL, FAULTED,
	// REMOVED, OFFLINE). Such an ESP can't be written, and is left out under the degraded-pool
	// acknowledgement, not failed.
	Offline string
}

// Addon is an installed addon and the API it was built for.
type Addon struct {
	Name string
	API  int
}

// DaemonCheck is one daemon's own config check, run from the new boot environment on this box's
// migrated config by its `flintwalld preflight`: unbound-checkconf, chronyd -p, sshd -t, nft -c,
// kea-dhcp4 and kea-dhcp6 -t, bird -p, keepalived --config-test, radvd --configtest (A-2069).
type DaemonCheck struct {
	Name   string
	OK     bool
	Output string
	// NotRun says why the daemons' checks did not run at all (a crash or a stop at the deadline),
	// where the entry stands for all of them.
	NotRun string
}

// Facts are what the box read. Fields left at their zero value for checks that can't run yet,
// such as daemon checks before extraction, are marked by the Have flags.
type Facts struct {
	Arch           string
	RunningVersion string
	RunningSchema  int
	// Floor is the security floor this box keeps: the highest it has committed, never lowered
	// (A-810). Empty is none yet. FloorErr is set when it can't be read, which refuses.
	Floor    string
	FloorErr string
	// BelowFloor is set only when someone at the local console confirmed installing below the
	// floor (fw-update's -below-floor). Nothing else sets it, and no API action can.
	BelowFloor bool

	PoolState     string // ONLINE, DEGRADED, FAULTED, SUSPENDED...
	Scrubbing     bool
	Resilvering   bool
	PoolFree      int64 // bytes, not counting zroot/reserved
	DownloadBytes int64 // still to fetch, 0 for a file already here
	PoolCompat    string

	ESPs []ESP
	// BootMenuWaits is set when the boot menu is set to wait for a key for ever, so a reboot of any kind,
	// including the one that returns a failed update to the old version, waits for someone at the console.
	BootMenuWaits bool

	RAM         int64
	ClockSynced bool

	SafeMode       bool
	ConfirmPending bool
	Busy           string // another update, a disk replace, an HA operation, a commit in flight

	EncryptedRoot bool

	// Watchdog is the proved timer's driver, or empty if none passed a self-test.
	Watchdog string
	// WatchdogUnflagged is a timer after which the self-test saw the box restart, though its driver
	// reports no reset cause (A-1745): not a proved timer, and said so.
	WatchdogUnflagged string
	BootNextFails     bool // the self-test saw firmware ignore BootNext
	Acks              []string

	Addons []Addon

	HaveModules   bool
	ModulesNeeded []string
	Allowlist     []string

	HaveDaemons bool
	Daemons     []DaemonCheck
}

// Acks an operator can give.
const (
	AckNoWatchdog = "no-watchdog"
	AckDegraded   = "degraded-pool"
	AckAddons     = "addons-disabled"
	AckEncrypted  = "encrypted-root"
)

// FloorRow is the security floor's check, on its own so an activation uses the same words.
func FloorRow(version, floor, floorErr string, below bool) Row {
	r := Row{Name: "security-floor", Value: version, Threshold: "at or above " + floor + ", the security floor this box keeps"}
	switch {
	case floorErr != "":
		// Fail closed: a floor that can't be read isn't taken as none.
		r.Status, r.Code, r.Threshold = Fail, "E-UPDATE-FLOOR", "a security floor that can be read: "+floorErr
	case floor == "":
		r.Status, r.Threshold = Pass, "no security floor yet"
	case release.CompareVersions(version, floor) >= 0:
		r.Status = Pass
	case below:
		r.Status = Warn
		r.Value += ", below the floor, confirmed at the local console"
	default:
		r.Status, r.Code = Fail, "E-UPDATE-FLOOR"
		r.Threshold += ": an older release has known security fixes missing. Only fw-update's -below-floor, at the local console, goes below it"
	}
	return r
}

func size(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%d bytes", n)
}

// Run checks everything it has facts for.
func Run(m *release.Manifest, f Facts) []Row {
	var out []Row
	add := func(r Row) {
		if r.Status == Warn && r.Ack != "" && slices.Contains(f.Acks, r.Ack) {
			r.Value += " (acknowledged)"
		}
		out = append(out, r)
	}

	if m.Arch != f.Arch {
		add(Row{Name: "arch", Status: Fail, Value: m.Arch, Threshold: f.Arch, Code: "E-UPDATE-ARCH"})
	} else {
		add(Row{Name: "arch", Status: Pass, Value: m.Arch, Threshold: f.Arch})
	}

	add(FloorRow(m.Version, f.Floor, f.FloorErr, f.BelowFloor))

	// An older version at or above the floor is an ordinary downgrade: shown, never blocked (A-810).
	vr := Row{Name: "version", Value: f.RunningVersion + " to " + m.Version, Threshold: "a newer version, or the same to reinstall"}
	switch c := release.CompareVersions(m.Version, f.RunningVersion); {
	case m.MinPrevious != "" && release.CompareVersions(f.RunningVersion, m.MinPrevious) < 0:
		vr.Status, vr.Code = Fail, "E-UPDATE-STEP"
		vr.Threshold = fmt.Sprintf("this box running %s or later", m.MinPrevious)
		if m.SteppingStone != "" {
			vr.Threshold += fmt.Sprintf(": install %s first", m.SteppingStone)
		}
	case c > 0:
		vr.Status = Pass
	case c == 0:
		vr.Status = Warn
		vr.Value += ", a reinstall"
	default:
		vr.Status = Warn
		vr.Value += ", an older version"
	}
	add(vr)

	sr := Row{Name: "config-schema", Value: fmt.Sprintf("this box %d, the release %d", f.RunningSchema, m.Schema), Threshold: "the release reads this box's schema or newer"}
	if m.Schema < f.RunningSchema {
		sr.Status, sr.Code = Fail, "E-UPDATE-MIGRATION"
		sr.Threshold = "an older release needs a config at its schema or older: activate a retained version, or restore a backup"
	} else {
		sr.Status = Pass
	}
	add(sr)

	need := f.DownloadBytes + m.ExtractedSize + m.ExtractedSize/10
	sp := Row{Name: "space", Value: size(f.PoolFree) + " free", Threshold: size(need) + ": the file still to fetch, the files, and 10%"}
	if f.PoolFree >= need {
		sp.Status = Pass
	} else {
		sp.Status, sp.Code = Fail, "E-UPDATE-SPACE"
	}
	add(sp)

	add(PoolRow(f.PoolState))
	if f.Scrubbing || f.Resilvering {
		what := "a scrub"
		if f.Resilvering {
			what = "a resilver"
		}
		add(Row{Name: "pool-activity", Status: Warn, Value: what + " is running", Threshold: "nothing running: the trial's import will be slower"})
	}

	cp := Row{Name: "pool-compat", Value: f.PoolCompat, Threshold: "one of " + strings.Join(m.PoolCompat, " ") + ", which the release's ZFS and its boot menu read"}
	if slices.Contains(m.PoolCompat, f.PoolCompat) {
		cp.Status = Pass
	} else {
		cp.Status, cp.Code = Fail, "E-UPDATE-POOL-COMPAT"
	}
	add(cp)

	if len(f.ESPs) == 0 {
		add(Row{Name: "esp", Status: Fail, Value: "none found", Threshold: "every disk's ESP", Code: "E-UPDATE-ESP"})
	}
	for _, e := range f.ESPs {
		r := Row{Name: "esp " + e.Device, Value: size(e.Free) + " free", Threshold: size(m.ESPBytes) + " for the trial's menu"}
		switch {
		case e.Offline != "":
			r.Status, r.Ack, r.Value = Warn, AckDegraded, "its disk is "+e.Offline+" in the pool, so this ESP is left out"
			r.Threshold = "every disk's ESP, or a disk that is not online left out and acknowledged: detach it or put it back to be bootable from both"
		case !e.Whole:
			r.Status, r.Code, r.Value = Fail, "E-UPDATE-ESP", "not whole: missing, not FAT, or without the menu, as while a new disk is still being made"
		case e.Free+e.TrialNow < m.ESPBytes:
			r.Status, r.Code = Fail, "E-UPDATE-ESP"
		default:
			r.Status = Pass
		}
		add(r)
	}

	rr := Row{Name: "memory", Value: size(f.RAM), Threshold: size(m.MinRAM)}
	switch {
	case m.MinRAM == 0 || f.RAM >= m.MinRAM+m.MinRAM/10:
		rr.Status = Pass
	case f.RAM >= m.MinRAM:
		rr.Status = Warn
		rr.Threshold += ", and this box is within 10% of it"
	default:
		rr.Status, rr.Code = Fail, "E-UPDATE-MEMORY"
	}
	add(rr)

	if f.ClockSynced {
		add(Row{Name: "clock", Status: Pass, Value: "synchronised", Threshold: "synchronised"})
	} else {
		add(Row{Name: "clock", Status: Warn, Value: "not synchronised", Threshold: "synchronised: a wrong clock makes certificates fail on the new version, which then fails its health check for the wrong reason"})
	}

	busy := Row{Name: "busy", Status: Pass, Value: "nothing in progress", Threshold: "no safe mode, pending confirm, other update, disk replace or commit in flight"}
	switch {
	case f.SafeMode:
		busy.Status, busy.Value = Fail, "safe mode is on"
	case f.ConfirmPending:
		busy.Status, busy.Value = Fail, "a commit waits for its confirmation"
	case f.Busy != "":
		busy.Status, busy.Value = Fail, f.Busy
	}
	if busy.Status == Fail {
		busy.Code = "E-UPDATE-BUSY"
	}
	add(busy)

	if f.BootMenuWaits {
		add(Row{Name: "boot-menu-wait", Status: Warn, Value: "the boot menu waits for a key for ever (boot-menu-timeout is -1)",
			Threshold: "a countdown: the trial's own menu counts down, but a version that fails its trial returns to a menu that waits, so the box stays down until someone is at the console"})
	}

	if f.EncryptedRoot {
		add(Row{Name: "encrypted-root", Status: Warn, Ack: AckEncrypted, Value: "the pool asks for a passphrase at boot",
			Threshold: "someone at the console within the trial's timer, and confirm=manual is used"})
	}

	switch {
	case f.BootNextFails:
		add(Row{Name: "boot-next", Status: Fail, Code: "E-UPDATE-NO-TRIAL", Value: "the self-test saw this firmware ignore BootNext",
			Threshold: "a self-test that passes: nothing can be tried on trial here"})
	case f.Watchdog == "" && f.WatchdogUnflagged != "":
		add(Row{Name: "watchdog", Status: Warn, Ack: AckNoWatchdog, Value: f.WatchdogUnflagged + " restarted the box in the self-test but its driver reports no reset cause, so it is not proved",
			Threshold: "a proved timer, or an acknowledgement, once, that this timer is likely to reset the box and that a hang during the trial may need a power cycle, which then returns to this version"})
	case f.Watchdog == "":
		add(Row{Name: "watchdog", Status: Warn, Ack: AckNoWatchdog, Value: "no timer has passed a self-test",
			Threshold: "a proved timer, or an acknowledgement that a hang during the trial needs a power cycle, which then returns to this version"})
	default:
		add(Row{Name: "watchdog", Status: Pass, Value: f.Watchdog, Threshold: "a proved timer"})
	}

	var off []string
	for _, a := range f.Addons {
		if (m.AddonAPI != 0 && a.API > m.AddonAPI) || a.API < m.AddonAPIMin {
			off = append(off, fmt.Sprintf("%s (API %d)", a.Name, a.API))
		}
	}
	if len(off) > 0 {
		add(Row{Name: "addons", Status: Warn, Ack: AckAddons, Value: "disabled by the new version: " + strings.Join(off, ", "),
			Threshold: fmt.Sprintf("API %d to %d", m.AddonAPIMin, m.AddonAPI)})
	} else if len(f.Addons) > 0 {
		add(Row{Name: "addons", Status: Pass, Value: fmt.Sprintf("%d compatible", len(f.Addons)), Threshold: fmt.Sprintf("API %d to %d", m.AddonAPIMin, m.AddonAPI)})
	}

	if f.HaveModules {
		var miss []string
		for _, mod := range f.ModulesNeeded {
			if !slices.Contains(f.Allowlist, mod) {
				miss = append(miss, mod)
			}
		}
		if len(miss) > 0 {
			add(Row{Name: "modules", Status: Fail, Code: "E-UPDATE-PREFLIGHT", Value: "not in the new image: " + strings.Join(miss, " "), Threshold: "every module this config needs"})
		} else {
			add(Row{Name: "modules", Status: Pass, Value: fmt.Sprintf("%d needed, all there", len(f.ModulesNeeded)), Threshold: "every module this config needs"})
		}
	}
	if f.HaveDaemons {
		out = append(out, DaemonRows(f.Daemons)...)
	}
	return out
}

// DaemonRows are the daemons' own checks, run once the new boot environment exists.
func DaemonRows(ds []DaemonCheck) []Row {
	var out []Row
	for _, d := range ds {
		if d.NotRun != "" {
			out = append(out, Row{Name: "daemon checks", Status: Warn, Value: "not run: " + strings.TrimSpace(d.NotRun), Threshold: "ran"})
			continue
		}
		r := Row{Name: "daemon " + d.Name, Status: Pass, Value: "accepts this box's migrated config", Threshold: "accepts it"}
		if v := strings.TrimSpace(d.Output); d.OK && v != "" {
			// What the check said: "not in use" for a daemon this config doesn't run.
			r.Value = v
		}
		if !d.OK {
			r.Status, r.Code, r.Value = Fail, "E-UPDATE-PREFLIGHT", strings.TrimSpace(d.Output)
		}
		out = append(out, r)
	}
	return out
}

// Blocking says what stops the update: failures, and warnings that need an acknowledgement that
// wasn't given. Going below the security floor is confirmed at the console, never by an ack.
func Blocking(rows []Row, acks []string) []Row {
	var out []Row
	for _, r := range rows {
		switch {
		case r.Status == Fail:
			out = append(out, r)
		case r.Status == Warn && r.Ack != "" && !slices.Contains(acks, r.Ack):
			out = append(out, r)
		}
	}
	return out
}

// PoolRow is the pool's row alone: an activation reads the pool and nothing else of preflight.
func PoolRow(state string) Row {
	pr := Row{Name: "pool", Value: state, Threshold: "ONLINE"}
	switch state {
	case "ONLINE":
		pr.Status = Pass
	case "DEGRADED":
		pr.Status, pr.Ack = Warn, AckDegraded
		pr.Threshold = "ONLINE, or DEGRADED acknowledged: a box on one disk of a mirror still needs its fixes"
	default:
		pr.Status, pr.Code = Fail, "E-UPDATE-POOL"
	}
	return pr
}

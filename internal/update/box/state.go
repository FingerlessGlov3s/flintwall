// Package box is fw-update's work on a box: install, prepare, arm, cancel, the trial, the old
// version's report, boot environments and status (A-601). Everything that touches the system goes
// through interfaces, so the plans are tested on any OS, and the OS tests run the same code.
package box

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/trust"
)

// Paths say where things are. Defaults has the box's.
type Paths struct {
	State      string // on the state dataset: records, security floor, index, key chain, operator keys
	Run        string // in RAM: keep and revert requests, mount points
	Staging    string // zroot/data/update's mount point: the staged file
	ImageKeys  string // the image's key list
	ImageChain string // the image's key chain
	Manifest   string // the image's build manifest, key=value
	Efivars    string
	Cmdline    string // /proc/cmdline
	Mounts     string // /proc/mounts
	SysNet     string // /sys/class/net
	SysWDT     string // /sys/class/watchdog
	ProcNet    string // /proc/net
	ProcSys    string // /proc/sys
	BootRun    string // A-83's boot-running file
	SSHDConfig string // the sshd_config the core writes, for the management ports
	// WebSettings is the settings the core gives the web process, which name the web and API ports.
	WebSettings string
	DMI         string // /sys/class/dmi/id
	Uptime      string // /proc/uptime
}

// Defaults are the box's paths.
var Defaults = Paths{
	State: "/var/lib/flintwall/update", Run: "/run/flintwall/update", Staging: "/var/lib/flintwall/staging",
	ImageKeys: "/usr/share/flintwall/update/keys", ImageChain: "/usr/share/flintwall/update/keychain",
	Manifest: "/usr/share/flintwall/manifest", Efivars: "/sys/firmware/efi/efivars", Cmdline: "/proc/cmdline",
	Mounts: "/proc/mounts", SysNet: "/sys/class/net", SysWDT: "/sys/class/watchdog", ProcNet: "/proc/net", ProcSys: "/proc/sys",
	BootRun: "/var/lib/flintwall/boot-running", DMI: "/sys/class/dmi/id", SSHDConfig: "/var/lib/flintwall/ssh/sshd_config",
	WebSettings: "/run/flintwall/web/settings.json", Uptime: "/proc/uptime",
}

func (p Paths) state(name string) string { return filepath.Join(p.State, name) }

// State files.
const (
	floorFile    = "security-floor"
	overrideFile = "below-floor.log"
	chainFile    = "keychain"
	operatorFile = "operator-keys"
	alarmFile    = "alarm.json"
	ackFile      = "acks"
	selftestFile = "selftest.json"
)

func readText(p string) (string, error) {
	b, err := os.ReadFile(p)
	if os.IsNotExist(err) {
		return "", nil
	}
	return string(b), err
}

// writeFile writes atomically, synced, so a power cut leaves the old or the new.
func writeFile(p string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Floor is the security floor: the highest any committed release or booted image has carried
// (A-810). It's on the state dataset, which no revert, activation, config rollback or backup
// restore writes, so nothing but a higher floor changes it. Empty is none yet, as on a box
// installed from an image without one. A file that is there and isn't a version is an error,
// never taken as none: the floor fails closed.
func (p Paths) Floor() (string, error) {
	s, err := readText(p.state(floorFile))
	if err != nil {
		return "", fmt.Errorf("%s: %w", floorFile, err)
	}
	v := strings.TrimSpace(s)
	if s != "" && !release.ValidVersion(v) {
		return "", fmt.Errorf("%s holds %q, which isn't a version", floorFile, shortText(v))
	}
	return v, nil
}

func shortText(s string) string {
	if len(s) > 40 {
		return s[:40] + "..."
	}
	return s
}

// RaiseFloor keeps a floor if it's higher than the one kept. It never lowers it, and an empty
// floor, a release that carries none, changes nothing.
func (p Paths) RaiseFloor(v string) error {
	if v == "" {
		return nil
	}
	if !release.ValidVersion(v) {
		return fmt.Errorf("security floor %q isn't a version", v)
	}
	cur, err := p.Floor()
	if err != nil {
		return err
	}
	if cur != "" && release.CompareVersions(v, cur) <= 0 {
		return nil
	}
	return writeFile(p.state(floorFile), []byte(v+"\n"), 0o600)
}

// Override is one install or activation below the security floor, confirmed at the local
// console (A-810). Each is kept, never removed.
type Override struct {
	Time    time.Time `json:"time"`
	What    string    `json:"what"` // install or activate
	Version string    `json:"version"`
	Floor   string    `json:"floor"`
	Console string    `json:"console"` // the terminal the confirmation came from
	By      string    `json:"by,omitempty"`
}

// RecordOverride appends an override to the state dataset's record, synced.
func (p Paths) RecordOverride(o Override) error {
	b, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(p.State, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(p.state(overrideFile), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(b, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Overrides reads the record of overrides.
func (p Paths) Overrides() ([]Override, error) {
	s, err := readText(p.state(overrideFile))
	if err != nil {
		return nil, err
	}
	var out []Override
	for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
		if l == "" {
			continue
		}
		var o Override
		if err := json.Unmarshal([]byte(l), &o); err != nil {
			return out, fmt.Errorf("%s is damaged: %w", overrideFile, err)
		}
		out = append(out, o)
	}
	return out, nil
}

// Trust loads what this box trusts: the image's keys, the image's chain and the chain kept on the
// state dataset, walked in that order, then operator keys. A chain that stops part-way is
// returned as a warning, with what was accepted before it.
func (p Paths) Trust() (*trust.Set, error, error) {
	text, err := readText(p.ImageKeys)
	if err != nil {
		return nil, nil, err
	}
	keys, err := trust.ParseList(text, "image", trust.AllRoles)
	if err != nil {
		return nil, nil, err
	}
	set := trust.New(keys)
	var chain []trust.Statement
	for _, f := range []string{p.state(chainFile), p.ImageChain} {
		t, err := readText(f)
		if err != nil {
			return nil, nil, err
		}
		c, err := trust.ParseChain(t)
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w", f, err)
		}
		chain = append(chain, c...)
	}
	walkErr := set.Walk(chain)
	ops, err := p.OperatorKeys()
	if err != nil {
		return nil, nil, err
	}
	if err := set.AddOperator(ops); err != nil {
		return nil, nil, err
	}
	return set, walkErr, nil
}

// KeepChain stores the statements a set accepted, so a later revert or activation can't undo a
// revocation. It only adds: a walk that stopped part-way applied fewer statements than the box
// already keeps, and what follows the stop may be a revocation. A stored chain that
// can't be read is not replaced by a shorter one.
func (p Paths) KeepChain(set *trust.Set) error {
	old, _ := readText(p.state(chainFile))
	merged := set.Applied
	if old != "" {
		kept, err := trust.ParseChain(old)
		if err != nil {
			return fmt.Errorf("the stored key chain can't be read, so it is not rewritten: %w", err)
		}
		have := map[int]bool{}
		for _, st := range kept {
			have[st.Seq] = true
		}
		merged = append([]trust.Statement{}, kept...)
		for _, st := range set.Applied {
			if !have[st.Seq] {
				merged = append(merged, st)
			}
		}
		sort.SliceStable(merged, func(i, j int) bool { return merged[i].Seq < merged[j].Seq })
	}
	text, err := trust.EncodeChain(merged)
	if err != nil {
		return err
	}
	if old == text {
		return nil
	}
	return writeFile(p.state(chainFile), []byte(text), 0o600)
}

// OperatorKeys are the keys an operator added, for private builds.
func (p Paths) OperatorKeys() ([]trust.Key, error) {
	text, err := readText(p.state(operatorFile))
	if err != nil {
		return nil, err
	}
	return trust.ParseList(text, "operator", trust.OperatorRoles)
}

// SetOperatorKeys replaces the operator's keys.
func (p Paths) SetOperatorKeys(keys []trust.Key) error {
	var b strings.Builder
	b.WriteString("# Operator keys, added with /system/update trust-key. One per line.\n")
	for _, k := range keys {
		b.WriteString(k.String() + "\n")
	}
	return writeFile(p.state(operatorFile), []byte(b.String()), 0o600)
}

// Alarm is what fw-update tells the core to raise, as a file the core reads: the core may be down
// when the old version reports a failed trial.
type Alarm struct {
	Kind     string    `json:"kind"`
	Severity string    `json:"severity"`
	Detail   string    `json:"detail"`
	Time     time.Time `json:"time"`
}

// Alarms reads the alarms fw-update has raised.
func (p Paths) Alarms() ([]Alarm, error) {
	b, err := os.ReadFile(p.state(alarmFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Alarm
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, fmt.Errorf("%s is damaged: %w", alarmFile, err)
	}
	return out, nil
}

// Raise adds an alarm, replacing one of the same kind.
func (p Paths) Raise(a Alarm) error {
	defer p.lockAlarms()()
	return p.raiseLocked(a)
}

func (p Paths) raiseLocked(a Alarm) error {
	cur, err := p.Alarms()
	if err != nil {
		cur = nil
	}
	var out []Alarm
	for _, x := range cur {
		if x.Kind != a.Kind {
			out = append(out, x)
		}
	}
	out = append(out, a)
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(p.state(alarmFile), b, 0o644)
}

// RaiseUnchanged raises an alarm unless the same one (kind, severity and words) is already up, which
// leaves the file and its time alone. A read of the status asks it every minute.
func (p Paths) RaiseUnchanged(a Alarm) error {
	defer p.lockAlarms()()
	if cur, err := p.Alarms(); err == nil {
		for _, x := range cur {
			if x.Kind == a.Kind && x.Severity == a.Severity && x.Detail == a.Detail {
				return nil
			}
		}
	}
	return p.raiseLocked(a)
}

// Clear removes an alarm by kind, as an acknowledgement or a later successful update does.
func (p Paths) Clear(kind string) error {
	defer p.lockAlarms()()
	cur, err := p.Alarms()
	if err != nil {
		return err
	}
	var out []Alarm
	for _, x := range cur {
		if x.Kind != kind {
			out = append(out, x)
		}
	}
	if len(out) == len(cur) {
		return nil
	}
	b, _ := json.MarshalIndent(out, "", "  ")
	return writeFile(p.state(alarmFile), b, 0o644)
}

// Acked lists what an operator has acknowledged once for this box, such as A-344's no-watchdog.
func (p Paths) Acked() []string {
	s, _ := readText(p.state(ackFile))
	return strings.Fields(s)
}

// Ack records an acknowledgement that holds for every later update.
func (p Paths) Ack(what string) error {
	cur := p.Acked()
	for _, a := range cur {
		if a == what {
			return nil
		}
	}
	return writeFile(p.state(ackFile), []byte(strings.Join(append(cur, what), "\n")+"\n"), 0o600)
}

// ImageInfo is the running image's own manifest, as the build writes it.
type ImageInfo struct {
	Version, Alpine, Kernel, ZFS, Schema string
	Fields                               map[string]string
}

// Image reads the running image's manifest.
func (p Paths) Image() (ImageInfo, error) {
	text, err := os.ReadFile(p.Manifest)
	if err != nil {
		return ImageInfo{}, err
	}
	f := map[string]string{}
	for _, l := range strings.Split(string(text), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok {
			f[k] = v
		}
	}
	if f["version"] == "" {
		return ImageInfo{}, errors.New(p.Manifest + " has no version")
	}
	return ImageInfo{Version: f["version"], Alpine: firstNonEmpty(f["alpine"], f["alpine_branch"]), Kernel: f["kernel"], ZFS: f["zfs"], Schema: f["schema"], Fields: f}, nil
}

// Running is the dataset / is mounted from.
func (p Paths) Running() (string, error) {
	text, err := os.ReadFile(p.Mounts)
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(text), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[1] == "/" && f[2] == "zfs" {
			return f[0], nil
		}
	}
	return "", errors.New("/ isn't a ZFS dataset")
}

// RunFlag is a request in RAM: keep, revert.
func (p Paths) RunFlag(name string) bool {
	_, err := os.Stat(filepath.Join(p.Run, name))
	return err == nil
}

// SetRunFlag makes a request.
func (p Paths) SetRunFlag(name string) error {
	if err := os.MkdirAll(p.Run, 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(p.Run, name), nil, 0o600)
}

// ProvedWatchdog is the driver recorded for this board on the command line (A-78), if any.
func (p Paths) ProvedWatchdog(boardID string) string {
	line, _ := readText(p.Cmdline)
	for _, f := range strings.Fields(line) {
		if v, ok := strings.CutPrefix(f, "flintwall.watchdog="); ok {
			drv, board, _ := strings.Cut(v, "@")
			if board == boardID {
				return drv
			}
		}
	}
	return ""
}

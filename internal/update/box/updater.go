package box

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/efi"
	"flintwall.org/flintwall/internal/update/preflight"
	"flintwall.org/flintwall/internal/update/release"
	"flintwall.org/flintwall/internal/update/trial"
)

// ESPDev is one disk's ESP.
type ESPDev struct {
	Disk, Device string
	Part         int
	// PartUUID is the partition's GUID, which the firmware's boot entry names it by. Empty when it could not
	// be read: the trial's entry is then not compared with the disk.
	PartUUID string
	// Offline is the pool's word for the disk when it is not ONLINE: its ESP is left out of every write.
	Offline string
}

// liveESPs are the ESPs that can be written: those whose disk the pool has online.
func (u *Updater) liveESPs() ([]ESPDev, error) {
	all, err := u.Sys.ESPs()
	if err != nil {
		return nil, err
	}
	var out []ESPDev
	for _, e := range all {
		if e.Offline != "" {
			u.logf("%s is left out: its disk is %s in the pool", e.Device, e.Offline)
			continue
		}
		out = append(out, e)
	}
	return out, nil
}

// Updater is fw-update. System gives it the box, and tests give it fakes.
type Updater struct {
	// ArmNote is what the last Arm said beyond success: that an encrypted root made the trial manual.
	ArmNote string
	P       Paths
	ZFS     bootenv.ZFS
	FW      efi.Firmware
	Core    Core
	Now     func() time.Time
	Arch    string
	Log     func(format string, a ...any)
	Sys     System
	// Console confirms going below the security floor, at the local console (A-810). Without one,
	// nothing goes below it.
	Console Console
	// Record keeps a watchdog driver the self-test proved for this board, as fw-platform watchdog-record does
	// (A-78). Nil keeps nothing.
	Record func(driver string) error
}

// System is what the updater does to the box beyond ZFS and the firmware.
type System interface {
	// ESPs lists every pool disk's ESP.
	ESPs() ([]ESPDev, error)
	// MountESP mounts an ESP, returning where, and how to unmount it.
	MountESP(dev string) (dir string, unmount func() error, err error)
	// Extract unpacks a payload into a mounted boot environment, and the release's own files into
	// releaseDir, refusing anything the list doesn't name (package payload).
	Extract(r io.Reader, beDir, releaseDir string, limit int64) error
	// Migrate runs the new image's migrations on its config clone, in a chroot of the new boot
	// environment, and its daemons' checks. It returns each daemon check's result.
	Migrate(be, configDS string) ([]preflight.DaemonCheck, error)
	// Facts reads what preflight needs that only the box knows.
	Facts(ctx context.Context) (preflight.Facts, error)
	// Reboot reboots the box.
	Reboot() error
	// MountBE mounts a boot environment's dataset read only somewhere of its own, even when it is the
	// running root, and returns where and how to unmount it.
	MountBE(ds string) (dir string, unmount func() error, err error)
	// BoardID is what a watchdog record is tied to (A-78).
	BoardID() string
	// ReleaseMounts unmounts what an install killed part-way left mounted under fw-update's own run
	// directory: the new boot environment, its config clone and the daemon checks' filesystems. verify
	// adds the read-only mount of the running version, which only the boot may take down, as nothing
	// else runs then.
	ReleaseMounts(verify bool) error
	// BaseChains reads the firewall's base chains (trial.ParseBaseChains), for the trial to
	// expect back. Empty when nft can't be read.
	BaseChains(ctx context.Context) []string
}

func (u *Updater) logf(format string, a ...any) {
	if u.Log != nil {
		u.Log(format, a...)
	}
}

func (u *Updater) bem() *bootenv.Manager {
	return &bootenv.Manager{ZFS: u.ZFS, Now: u.Now, MountDir: filepath.Join(u.P.Run, "be"), ReadSchema: u.readSchema}
}

// readSchema finds a boot environment's config schema from its manifest: the running one's is the
// file the image has, another's is read from its dataset, mounted read-only for the read
// A dataset that can't be mounted or has no schema line is unknown.
func (u *Updater) readSchema(b bootenv.BE) (int, error) {
	if b.Running {
		img, err := u.P.Image()
		if err != nil {
			return 0, err
		}
		return schemaOf(img.Schema)
	}
	dir := filepath.Join(u.P.Run, "be-schema")
	if err := u.ZFS.Mount(b.Dataset, dir); err != nil {
		return 0, err
	}
	text, rerr := os.ReadFile(filepath.Join(dir, "usr", "share", "flintwall", "manifest"))
	if uerr := u.ZFS.Unmount(dir); uerr != nil {
		return 0, uerr
	}
	if rerr != nil {
		return 0, rerr
	}
	for _, l := range strings.Split(string(text), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(l), "="); ok && k == "schema" {
			return schemaOf(v)
		}
	}
	return 0, errors.New("the manifest has no schema line")
}

func schemaOf(v string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%q is not a config schema version", v)
	}
	return n, nil
}

func (u *Updater) store() trial.Store { return trial.Store{Dir: u.P.State} }

// Refusal is an update stopped by preflight, with every row.
type Refusal struct {
	Rows     []preflight.Row
	Blocking []preflight.Row
}

func (r *Refusal) Error() string {
	var s []string
	for _, b := range r.Blocking {
		code := b.Code
		if code == "" {
			code = "E-UPDATE-PREFLIGHT"
		}
		s = append(s, fmt.Sprintf("%s %s: %s (needs %s)", code, b.Name, b.Value, b.Threshold))
		if b.Ack != "" && b.Status == preflight.Warn {
			s[len(s)-1] += ", acknowledge with ack=" + b.Ack
		}
	}
	return "the update can't go ahead: " + strings.Join(s, "; ")
}

// Options are an install's.
type Options struct {
	By, How string
	// Source says where the release came from, for the history: a staged file's name.
	Source string
	Acks   []string
	// Force activates a version that failed its trial. It has nothing to do with the security
	// floor, which no flag an API caller can pass gets past (A-810).
	Force bool
	// BelowFloor asks to go below the security floor, which the local console then confirms.
	BelowFloor bool
	// Check runs everything up to the reboot and then discards it: install check=yes.
	Check bool
	// Prepare stops before arming, for a reboot later.
	Prepare bool
	// NoReboot arms the trial and leaves the reboot to the caller, after its reboot-delay.
	NoReboot bool
	Settings trial.Settings
	// Expect is the index entry a downloaded file was fetched for. Nil for a file put there by hand.
	Expect *Expect
}

// Prepared is what fw-update keeps about a prepared boot environment until it's armed.
type Prepared struct {
	BE string `json:"be"`
	// Acks are the acknowledgements the install was given: the arm is a separate command that takes none, and
	// the trial's record needs to know a degraded pool was acknowledged (found by OS test 56).
	Acks     []string          `json:"acks,omitempty"`
	From     string            `json:"from"`
	Manifest map[string]string `json:"manifest"`
	Version  string            `json:"version"`
	Counter  int               `json:"counter"`
	ZBM      string            `json:"zbm,omitempty"` // the new menu, staged, if the release carries one
	// ZBMSHA256 is the hash the signed manifest gives that menu. Every read of the staged file checks
	// it again, as the file sits in staging from the install to the commit.
	ZBMSHA256 string          `json:"zbm-sha256,omitempty"`
	Rows      []preflight.Row `json:"preflight"`
	By, How   string
	Source    string `json:"source,omitempty"`
	// Reclone makes the config clone again whatever the revision says: a retry's, as the failed
	// trial may have changed it.
	Reclone bool `json:"reclone,omitempty"`
	// Reused says the boot environment was on the box before this was prepared: an activation or a
	// retry arms a version that was already installed. A cancel gives it back as it was, with WasState
	// and WasReason, and never destroys it. An install made its boot environment, so only
	// its cancel discards it.
	Reused    bool   `json:"reused,omitempty"`
	WasState  string `json:"was-state,omitempty"`
	WasReason string `json:"was-reason,omitempty"`
}

// reused says whether this boot environment is one an install did not make. A record written before
// the field existed is told by how it was made.
func (p *Prepared) reused() bool { return p.Reused || p.How == "activate" || p.How == "retry" }

const (
	preparedFile = "prepared.json"
	// manifestDir holds the manifest of each version this box installed, by boot environment name.
	manifestDir = "manifests"
)

func (u *Updater) loadPrepared() (*Prepared, error) {
	b, err := os.ReadFile(u.P.state(preparedFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Prepared
	return &p, json.Unmarshal(b, &p)
}

func (u *Updater) savePrepared(p *Prepared) error {
	if p == nil {
		err := os.Remove(u.P.state(preparedFile))
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return writeFile(u.P.state(preparedFile), b, 0o600)
}

func manifestMap(m *release.Manifest) map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(string(m.Encode()), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			out[k] = v
		}
	}
	return out
}

// Verify opens a release file the way a box does: format, signature from a trusted key, the
// key chain it carries, arch, and the whole payload's hash. The chain's new statements are kept.
// It reads the path once, into fw-update's own copy, and returns the copy: every later read, the
// extraction among them, is of the bytes checked here, never the path again (S-1).
func (u *Updater) Verify(path string) (*release.Header, ReleaseFile, error) {
	return u.VerifyExpect(path, nil)
}

// VerifyExpect is Verify for a file that was fetched for an index entry (A-1395): the copy's SHA-256
// is checked against the entry before anything else reads it as a release, and the signed manifest's
// version, channel and architecture must be the entry's, E-UPDATE-INDEX-MATCH. With no expectation it
// is Verify.
func (u *Updater) VerifyExpect(path string, exp *Expect) (*release.Header, ReleaseFile, error) {
	pf, err := openPrivate(path, u.P.Staging)
	if err != nil {
		return nil, nil, err
	}
	f := pf.(*private)
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if exp != nil {
		if err := exp.checkHash(f, st.Size()); err != nil {
			f.Close()
			return nil, nil, err
		}
	}
	set, chainWarn, err := u.P.Trust()
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if chainWarn != nil {
		u.logf("warning: the key chain this box keeps stopped: %v", chainWarn)
	}
	h, err := release.Open(f, set)
	if err == nil {
		err = h.CheckArch(u.Arch)
	}
	if err == nil && exp != nil {
		err = exp.checkManifest(h.Manifest)
	}
	if err == nil {
		err = h.Payload(f, st.Size())
	}
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	if h.ChainErr != nil {
		u.logf("warning: the file's key chain stopped: %v", h.ChainErr)
	}
	if err := u.P.KeepChain(set); err != nil {
		f.Close()
		return nil, nil, err
	}
	return h, f, nil
}

// Preflight runs the checks that need no boot environment yet.
func (u *Updater) Preflight(ctx context.Context, m *release.Manifest, o Options) ([]preflight.Row, error) {
	return u.preflight(ctx, m, o, false)
}

// preflight runs them, with below set only once the console confirmed going below the floor.
func (u *Updater) preflight(ctx context.Context, m *release.Manifest, o Options, below bool) ([]preflight.Row, error) {
	f, err := u.Sys.Facts(ctx)
	if err != nil {
		return nil, err
	}
	f.Floor, f.FloorErr, f.BelowFloor = "", "", below
	if floor, err := u.P.Floor(); err != nil {
		f.FloorErr = err.Error()
	} else {
		f.Floor = floor
	}
	f.Acks = append(append([]string{}, o.Acks...), u.P.Acked()...)
	if rec, err := u.store().Load(); err == nil && rec.Result == "" {
		f.Busy = fmt.Sprintf("an update to %s is armed or on trial", rec.ToVersion)
	}
	if p, _ := u.loadPrepared(); p != nil && f.Busy == "" {
		f.Busy = fmt.Sprintf("%s is prepared: install it, or cancel it first", p.Version)
	}
	return preflight.Run(m, f), nil
}

// Install verifies a release file, runs preflight, prepares a boot environment from it and arms
// its trial. It returns preflight's rows.
func (u *Updater) Install(ctx context.Context, path string, o Options) ([]preflight.Row, error) {
	h, f, err := u.VerifyExpect(path, o.Expect)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := h.Manifest
	ov, err := u.belowFloor(m.Version, o, "install")
	if err != nil {
		return nil, err
	}
	rows, err := u.preflight(ctx, m, o, ov != nil)
	if err != nil {
		return nil, err
	}
	acks := append(append([]string{}, o.Acks...), u.P.Acked()...)
	if b := preflight.Blocking(rows, acks); len(b) > 0 {
		return rows, &Refusal{Rows: rows, Blocking: b}
	}
	if ov != nil {
		if o.Check {
			ov.What = "install check"
		}
		if err := u.recordOverride(ov); err != nil {
			return rows, err
		}
	}
	for _, a := range o.Acks {
		if a == preflight.AckNoWatchdog {
			// A-344: asked once, and kept.
			if err := u.P.Ack(a); err != nil {
				return rows, err
			}
		}
	}
	bem := u.bem()
	u.releaseMounts(false)
	if gone, err := bem.CleanInterrupted(); err != nil {
		return rows, err
	} else if len(gone) > 0 {
		u.logf("removed %s, left half-made by an interrupted update", strings.Join(gone, ", "))
	}
	if err := u.sweepStaging(bem); err != nil {
		return rows, err
	}
	running, err := u.P.Running()
	if err != nil {
		return rows, err
	}
	from := filepath.Base(running)
	cs, err := u.Core.Status(ctx)
	if err != nil {
		return rows, fmt.Errorf("the core isn't answering, so the running config's revision can't be read: %w", err)
	}
	name, err := bem.Create(bootenv.Spec{Version: m.Version, Alpine: m.Alpine, Kernel: m.Kernel, Counter: m.Counter, Schema: m.Schema, InstalledBy: o.By, From: from, ZFS: m.ZFS, BootMenu: m.ZBMVersion})
	if err != nil {
		if name != "" {
			_ = bem.Discard(name)
		}
		return rows, err
	}
	u.logf("preparing %s in %s", m.Version, bootenv.Dataset(name))
	relDir := filepath.Join(u.P.Staging, name)
	fail := func(err error) ([]preflight.Row, error) {
		if derr := bem.Discard(name); derr != nil {
			u.logf("couldn't discard %s after a failure: %v", name, derr)
		}
		// What was extracted goes with it: staging has a quota, and a failed install's files would
		// count against the next one's.
		if rerr := os.RemoveAll(relDir); rerr != nil {
			u.logf("couldn't remove %s after a failure: %v", relDir, rerr)
		}
		return rows, err
	}
	// A fresh directory that only root can enter, never one that was there: what is staged
	// here is written to every ESP later.
	if err := os.MkdirAll(u.P.Staging, 0o700); err != nil {
		return fail(err)
	}
	if err := os.RemoveAll(relDir); err != nil {
		return fail(err)
	}
	if err := os.Mkdir(relDir, 0o700); err != nil {
		return fail(err)
	}
	if err := u.Sys.Extract(release.PayloadReader(f, m), bem.MountDir, relDir, m.ExtractedSize); err != nil {
		return fail(fmt.Errorf("E-UPDATE-PAYLOAD: %w", err))
	}
	if err := u.keepFileList(name, release.PayloadReader(f, m)); err != nil {
		return fail(err)
	}
	// /usr is merged, so /sbin is a link: init is read where it really is, never through a link that
	// could point at this box's own root.
	if _, err := os.Lstat(filepath.Join(bem.MountDir, "usr", "sbin", "init")); err != nil {
		if _, err2 := os.Lstat(filepath.Join(bem.MountDir, "sbin", "init")); err2 != nil || isLink(filepath.Join(bem.MountDir, "sbin")) {
			return fail(fmt.Errorf("E-UPDATE-PAYLOAD: the boot environment has no /sbin/init: %w", err))
		}
	}
	if err := bem.Seal(name); err != nil {
		return fail(err)
	}
	if err := bem.CloneConfig(name, from, cs.Running); err != nil {
		return fail(err)
	}
	daemons, err := u.Sys.Migrate(name, bootenv.Config(name))
	if err != nil {
		return fail(fmt.Errorf("E-UPDATE-MIGRATION: %w", err))
	}
	rows = append(rows, preflight.DaemonRows(daemons)...)
	if b := preflight.Blocking(rows, acks); len(b) > 0 {
		_, _ = fail(nil)
		return rows, &Refusal{Rows: rows, Blocking: b}
	}
	if o.Check {
		_, _ = fail(nil)
		_ = os.RemoveAll(relDir)
		return rows, nil
	}
	if err := bem.SetState(name, bootenv.Prepared, ""); err != nil {
		return fail(err)
	}
	p := &Prepared{BE: name, From: from, Manifest: manifestMap(m), Version: m.Version, Counter: m.Counter, Rows: rows, By: o.By, How: o.How, Source: o.Source, Acks: acks}
	if m.ZBMIncluded {
		p.ZBM, p.ZBMSHA256 = filepath.Join(relDir, "zfsbootmenu.efi"), m.ZBMSHA256
		if _, err := readMenu(p.ZBM, p.ZBMSHA256); err != nil {
			return fail(err)
		}
	}
	if err := u.savePrepared(p); err != nil {
		return fail(err)
	}
	// Kept for retry, which runs preflight again on a version that failed its trial.
	if err := writeFile(u.P.state(filepath.Join(manifestDir, name)), m.Encode(), 0o600); err != nil {
		return fail(err)
	}
	if o.Prepare {
		u.logf("%s is prepared as %s", m.Version, name)
		return rows, nil
	}
	return rows, u.Arm(ctx, o)
}

// sweepStaging removes the directories in staging that belong to no boot environment: an install
// that was killed, or lost power, after it extracted and before its boot environment was whole
// leaves one, and its boot environment is discarded without it. Files (the staged releases) stay.
func (u *Updater) sweepStaging(bem *bootenv.Manager) error {
	ents, err := os.ReadDir(u.P.Staging)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	names, err := bem.Names()
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, n := range names {
		have[n] = true
	}
	for _, e := range ents {
		// .fw-update-* is this install's own private copy of the release, open right now.
		if !e.IsDir() || have[e.Name()] || strings.HasPrefix(e.Name(), ".") || e.Name() == DownloadDirName {
			continue
		}
		u.logf("removed %s from staging, left by an install that didn't finish", e.Name())
		if err := os.RemoveAll(filepath.Join(u.P.Staging, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func isLink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// writeTrialMenus writes TRIAL.EFI on every ESP: the new menu if the release has one, or this
// box's own, with the trial's command line on it, made from the normal menu's so the pool's GUID,
// the consoles and the watchdog record carry over.
func (u *Updater) writeTrialMenus(dataset, newMenu, menuSHA string, seconds int) ([]ESPDev, error) {
	esps, err := u.liveESPs()
	if err != nil {
		return nil, err
	}
	if len(esps) == 0 {
		return nil, errors.New("E-UPDATE-ESP: no ESP found on the pool's disks")
	}
	var fresh []byte
	if newMenu != "" {
		if fresh, err = readMenu(newMenu, menuSHA); err != nil {
			return nil, err
		}
	}
	// One ESP at a time, so one is always whole on a mirror.
	for _, e := range esps {
		dir, unmount, err := u.Sys.MountESP(e.Device)
		if err != nil {
			return nil, fmt.Errorf("E-UPDATE-ESP: %s: %w", e.Device, err)
		}
		esp := &efi.ESP{Dir: dir}
		normal, err := esp.Read(efi.MenuFile)
		if err == nil {
			base := normal
			if fresh != nil {
				base = fresh
			}
			var line string
			if line, err = efi.Cmdline(normal); err == nil {
				var out []byte
				if out, err = efi.SetCmdline(base, efi.TrialCmdline(line, dataset, seconds)); err == nil {
					err = esp.Write(efi.TrialFile, out)
				}
			}
		}
		if uerr := unmount(); err == nil {
			err = uerr
		}
		if err != nil {
			return nil, fmt.Errorf("E-UPDATE-ESP: %s: %w", e.Device, err)
		}
	}
	return esps, nil
}

// resetTrialMenus makes TRIAL.EFI a copy of the normal menu on every ESP, so a stray boot of the
// trial entry boots the box normally (M10's audit, "The trial's boot entry afterwards"). With a new
// menu, it's put in place as the normal one first, the old kept as PREVIOUS.EFI.
//
// A new menu that can't be read, or doesn't match its hash, is reported and not installed, and the
// rest is still done: TRIAL.EFI is made a copy of the old normal menu, so a stray boot of the trial
// entry boots the box normally.
// trialMenuArmed says whether TRIAL.EFI on any live ESP holds a trial's command line: a boot through the
// trial entry would then run the version it names.
func (u *Updater) trialMenuArmed() bool {
	esps, err := u.liveESPs()
	if err != nil {
		return false
	}
	for _, e := range esps {
		dir, unmount, err := u.Sys.MountESP(e.Device)
		if err != nil {
			continue
		}
		b, rerr := (&efi.ESP{Dir: dir}).Read(efi.TrialFile)
		_ = unmount()
		if rerr != nil {
			continue
		}
		if line, err := efi.Cmdline(b); err == nil && efi.IsTrialCmdline(line) {
			return true
		}
	}
	return false
}

// resetStrayTrialMenus puts TRIAL.EFI back to the normal menu when no record is open and a live ESP's file
// still holds a trial's line: a power cut between the menus and the record, or a reset that
// failed on an ESP, or whose disk was out, when the trial's report closed the record and removed the
// preparation. Nothing but the line itself is asked for: a preparation is not needed.
func (u *Updater) resetStrayTrialMenus() {
	if !u.trialMenuArmed() {
		return
	}
	if err := u.resetTrialMenus("", ""); err != nil {
		u.logf("couldn't put the trial's boot menu back: %v", err)
		return
	}
	u.logf("put the trial's boot menu back: it held a trial no record names")
}

func (u *Updater) resetTrialMenus(newMenu, menuSHA string) error {
	esps, err := u.liveESPs()
	if err != nil {
		return err
	}
	var errs []error
	var fresh []byte
	if newMenu != "" {
		if fresh, err = readMenu(newMenu, menuSHA); err != nil {
			fresh = nil
			errs = append(errs, fmt.Errorf("the new boot menu was not installed: %w", err))
		}
	}
	for _, e := range esps {
		dir, unmount, err := u.Sys.MountESP(e.Device)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		esp := &efi.ESP{Dir: dir}
		err = func() error {
			normal, err := esp.Read(efi.MenuFile)
			if err != nil {
				return err
			}
			if fresh != nil {
				line, err := efi.Cmdline(normal)
				if err != nil {
					return err
				}
				menu, err := efi.SetCmdline(fresh, line)
				if err != nil {
					return err
				}
				if err := esp.Write(efi.PreviousFile, normal); err != nil {
					return err
				}
				if err := esp.Write(efi.MenuFile, menu); err != nil {
					return err
				}
				if err := esp.Write(efi.FallbackFile, menu); err != nil {
					return err
				}
				normal = menu
			}
			return esp.Write(efi.TrialFile, normal)
		}()
		if uerr := unmount(); err == nil {
			err = uerr
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Device, err))
		}
	}
	return errors.Join(errs...)
}

// before records what's healthy now, for the trial to expect back.
func (u *Updater) before(ctx context.Context, rev int, s trial.Settings, healthChecks []string) trial.Before {
	b := trial.Before{Revision: rev, HealthChecks: healthChecks}
	b.Forwarding4, b.Forwarding6 = u.P.Forwarding()
	b.BaseChains = u.Sys.BaseChains(ctx)
	if ids, exposed, err := ReadListeners(ctx, u.Core); err != nil {
		u.logf("the listening sockets could not be read before the reboot, so the trial can't compare them: %v", err)
	} else {
		b.ListenersRead, b.Listeners, b.ListenerIDs = true, exposed, sortedKeys(ids)
	}
	for mac, up := range u.P.PhysicalMACs() {
		if up {
			b.Interfaces = append(b.Interfaces, mac)
		}
	}
	slices.Sort(b.Interfaces)
	b.Management = Management(u.P.Listening(), u.P.ManagementPorts())
	slices.Sort(b.Management)
	for _, w := range WatchedFor(s) {
		rows, err := u.Core.Rows(ctx, w.Path)
		if err != nil {
			continue
		}
		for _, r := range rows {
			id, name := rowName(r)
			if id == "" {
				continue
			}
			st, err := u.Core.RowStatus(ctx, w.Path, id)
			if err != nil || asString(st[w.Field]) != w.Want {
				continue
			}
			b.Up = append(b.Up, trial.Item{Kind: w.Kind, Path: w.Path, Row: id, Name: name, Field: w.Field, Want: w.Want, Family: w.Family})
		}
	}
	return b
}

// Arm arms the prepared boot environment's trial, and reboots unless told not to. If the running
// config has moved on since it was cloned, the clone is made again and migrated again first.
func (u *Updater) Arm(ctx context.Context, o Options) error {
	p, err := u.loadPrepared()
	if err != nil {
		return err
	}
	if p == nil {
		return errors.New("nothing is prepared")
	}
	bem := u.bem()
	cs, err := u.Core.Status(ctx)
	if err != nil {
		return fmt.Errorf("the core isn't answering: %w", err)
	}
	if cs.Safe != nil || cs.Confirm != nil {
		return errors.New("E-UPDATE-BUSY: safe mode or a pending confirm is in progress")
	}
	did := false
	if p.How != "activate" {
		// An activated version boots its own config as it was, so there's nothing to clone again.
		if p.Reclone {
			did, err = true, bem.Recut(p.BE, p.From, cs.Running)
		} else {
			did, err = bem.Reclone(p.BE, p.From, cs.Running)
		}
		if err != nil {
			return err
		}
	}
	if did {
		u.logf("the config moved on to revision %d since %s was prepared: cloned and migrated again", cs.Running, p.Version)
		if _, err := u.Sys.Migrate(p.BE, bootenv.Config(p.BE)); err != nil {
			return fmt.Errorf("E-UPDATE-MIGRATION: on the config as it is now, so nothing is armed: %w", err)
		}
	}
	s := o.Settings
	if s.Watchdog == 0 {
		hc, ia := s.HealthChecks, s.IncludeAddons
		s = trial.Defaults
		s.HealthChecks, s.IncludeAddons = hc, ia
	}
	// An encrypted root may stop at its unlock prompt on the reboot, so a person confirms the new
	// version whatever confirm says (A-2660). The record, the log and the arm note all say so.
	forced := ""
	if u.encryptedRoot() && s.Confirm != "manual" {
		s.Confirm = "manual"
		if s.ConfirmTimeout <= 0 {
			s.ConfirmTimeout = trial.Defaults.ConfirmTimeout
		}
		forced = ConfirmForcedNote
	}
	u.ArmNote = forced
	ds := bootenv.Dataset(p.BE)
	esps, err := u.writeTrialMenus(ds, p.ZBM, p.ZBMSHA256, int(s.Watchdog/time.Second))
	if err != nil {
		// A mirror's first ESP may hold the trial's line by now.
		u.unarmMenus()
		return err
	}
	guid, _ := u.ZFS.Get(ds, "guid")
	img, _ := u.P.Image()
	armAcks := append(append([]string{}, o.Acks...), p.Acks...)
	rec := &trial.Record{ID: newID(), BE: p.BE, Dataset: ds, GUID: guid, From: p.From, FromVersion: img.Version, ToVersion: p.Version,
		By: firstNonEmpty(o.By, p.By), How: firstNonEmpty(o.How, p.How), Source: p.Source, Preflight: recordRows(p.Rows, armAcks),
		Armed: u.Now().UTC(), Settings: s, Before: u.before(ctx, cs.Running, s, s.HealthChecks)}
	rec.Before.PoolDegraded = poolDegradedAcked(p.Rows, armAcks)
	rec.Reached(trial.StageArmed, forced, u.Now())
	if forced != "" {
		rec.Preflight = append(rec.Preflight, trial.PreflightRow{Name: "confirm", Status: preflight.Warn, Value: forced,
			Threshold: "confirm=manual: someone keeps the new version before manual-confirm-timeout"})
		u.logf("%s", forced)
	}
	// The record is written before BootNext, so whatever boots next finds it.
	if err := u.store().Save(rec); err != nil {
		u.unarmMenus()
		return err
	}
	if err := bem.SetState(p.BE, bootenv.Pending, ""); err != nil {
		u.unarmMenus()
		return err
	}
	// The entry's number is in the record before BootNext is set.
	cancel := func(err error) error {
		_ = bem.SetState(p.BE, bootenv.Prepared, "")
		_ = efi.EndTrial(u.FW)
		u.unarmMenus() // menu at failed arm
		rec.Result, rec.Reason, rec.Ended = trial.ResultCancelled, "the trial couldn't be armed: "+err.Error(), u.Now().UTC()
		_ = u.store().Save(rec)
		_ = u.store().Close(rec)
		return fmt.Errorf("E-UPDATE-NO-TRIAL: %w", err)
	}
	entry, err := efi.TrialEntryOn(u.FW, esps[0].Disk, esps[0].Part, esps[0].PartUUID)
	if err != nil {
		return cancel(err)
	}
	rec.Entry = entry
	if err := u.store().Save(rec); err != nil {
		return cancel(err)
	}
	if err := efi.SetTrialNext(u.FW, entry); err != nil {
		return cancel(err)
	}
	u.logf("armed %s's trial on boot entry %s, record %s", p.Version, entry, rec.ID)
	if o.NoReboot {
		return nil
	}
	return u.Reboot()
}

// unarmMenus puts TRIAL.EFI back to the normal menu after an arm that did not finish. A failure is said.
func (u *Updater) unarmMenus() {
	if err := u.resetTrialMenus("", ""); err != nil {
		u.logf("couldn't put the trial's boot menu back: %v", err)
	}
}

// ConfirmForcedNote is what arming says when an encrypted root made the trial manual.
const ConfirmForcedNote = "the root is encrypted, so this trial is confirm=manual whatever confirm says: keep the new version once the box is up"

// encryptedRoot says whether the root dataset is encrypted, as preflight reads it.
func (u *Updater) encryptedRoot() bool {
	v, err := u.ZFS.Get(bootenv.Root, "encryption")
	v = strings.TrimSpace(v)
	return err == nil && v != "" && v != "off" && v != "-"
}

// poolDegradedAcked says whether the pool was DEGRADED at preflight and the install acknowledged it, so the
// trial accepts a pool that is still degraded.
func poolDegradedAcked(rows []preflight.Row, acks []string) bool {
	for _, r := range rows {
		if r.Name == "pool" && r.Status == preflight.Warn && r.Ack == preflight.AckDegraded && slices.Contains(acks, r.Ack) {
			return true
		}
	}
	return false
}

func recordRows(rows []preflight.Row, acks []string) []trial.PreflightRow {
	var out []trial.PreflightRow
	for _, r := range rows {
		v := r.Value
		if r.Status == preflight.Warn && r.Ack != "" && slices.Contains(acks, r.Ack) && !strings.HasSuffix(v, "(acknowledged)") {
			v += " (acknowledged)"
		}
		out = append(out, trial.PreflightRow{Name: r.Name, Status: r.Status, Value: v, Threshold: r.Threshold, Code: r.Code})
	}
	return out
}

// Reboot records the reboot in an armed trial's record, then reboots.
func (u *Updater) Reboot() error {
	rec, err := u.store().Load()
	if err != nil {
		return err
	}
	rec.Reached(trial.StageRebooting, "", u.Now())
	rec.RebootAt = u.Now().UTC()
	if err := u.store().Save(rec); err != nil {
		return err
	}
	return u.Sys.Reboot()
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// Cancel discards what's prepared or armed and not yet booted: BootNext cleared, the boot
// environment and its config clone gone, and nothing left behind.
func (u *Updater) Cancel() error {
	running, err := u.P.Running()
	if err != nil {
		return err
	}
	// An install that was killed part-way (a cancel, the core stopping) leaves its mounts and a boot
	// environment marked preparing; both go with the cancel, so nothing blocks the next install until a
	// reboot.
	u.releaseMounts(false)
	if gone, err := u.bem().CleanInterrupted(); err != nil {
		return err
	} else if len(gone) > 0 {
		u.logf("removed %s, left half-made by an interrupted update", strings.Join(gone, ", "))
	}
	rec, err := u.store().Load()
	switch {
	case err == nil && rec.Result == "" && rec.Dataset == running:
		return errors.New("this boot is the trial: revert ends it")
	case err == nil && rec.Result == "":
		if err := efi.EndTrial(u.FW); err != nil {
			return err
		}
		// TRIAL.EFI goes back to the normal menu too: the version the trial named may still be on the
		// box, and a boot through the trial entry would run it with no record.
		if err := u.resetTrialMenus("", ""); err != nil { // menu at cancel
			return fmt.Errorf("couldn't put the trial's boot menu back: %w", err)
		}
		rec.Result, rec.Reason, rec.Ended = trial.ResultCancelled, "cancelled before the reboot", u.Now().UTC()
		if err := u.store().Save(rec); err != nil {
			return err
		}
		if err := u.store().Close(rec); err != nil {
			return err
		}
	case err != nil && !errors.Is(err, trial.ErrNoRecord):
		return err
	default:
		u.resetStrayTrialMenus()
	}
	p, err := u.loadPrepared()
	if err != nil {
		return err
	}
	if p != nil && bootenv.Dataset(p.BE) == running {
		// What a commit cut short left behind: the version it names is the one running, so there is
		// nothing to discard or put back, and the file is all that is left.
		u.logf("removed the record of %s's preparation: it is the version running", p.Version)
		return u.savePrepared(nil)
	}
	if p != nil {
		if p.reused() {
			// A version already on the box is put back as it was, never discarded.
			if err := u.restoreReused(p); err != nil {
				return err
			}
			return u.savePrepared(nil)
		}
		if err := u.bem().Discard(p.BE); err != nil {
			return err
		}
		_ = os.RemoveAll(filepath.Join(u.P.Staging, p.BE))
		_ = os.Remove(u.P.state(filepath.Join(manifestDir, p.BE)))
		return u.savePrepared(nil)
	}
	return nil
}

// releaseMounts takes down what a killed install left mounted. A failure is said, and the discard that
// follows fails with its own reason if the mount is still there.
func (u *Updater) releaseMounts(verify bool) {
	if err := u.Sys.ReleaseMounts(verify); err != nil {
		u.logf("couldn't unmount what an interrupted update left: %v", err)
	}
}

// restoreReused gives an activated or retried version back its state from before: committed or the
// installer's (no mark), or failed with its reason. It touches only a mark the arming set.
func (u *Updater) restoreReused(p *Prepared) error {
	if !u.ZFS.Exists(bootenv.Dataset(p.BE)) {
		return nil
	}
	cur, _ := u.bem().State(p.BE)
	if cur != bootenv.Prepared && cur != bootenv.Pending {
		return nil
	}
	was, reason := p.WasState, p.WasReason
	if !p.Reused && p.How == "retry" {
		was, reason = bootenv.Failed, firstNonEmpty(reason, "a retry that was cancelled")
	}
	if was == "" {
		if err := u.ZFS.Inherit(bootenv.Dataset(p.BE), bootenv.PropTrial); err != nil {
			return err
		}
		return u.ZFS.Inherit(bootenv.Dataset(p.BE), bootenv.PropReason)
	}
	return u.bem().SetState(p.BE, was, reason)
}

// armReused arms a prepared activation or retry. If arming fails before any trial is open, the version
// goes back as it was and nothing stays prepared: the core cancels after such a failure, and that
// cancel finds nothing to do.
func (u *Updater) armReused(ctx context.Context, p *Prepared, o Options) error {
	err := u.Arm(ctx, o)
	if err == nil {
		return nil
	}
	if rec, lerr := u.store().Load(); lerr == nil && rec.Result == "" {
		return err
	}
	if rerr := u.restoreReused(p); rerr != nil {
		return errors.Join(err, rerr)
	}
	if rerr := u.savePrepared(nil); rerr != nil {
		return errors.Join(err, rerr)
	}
	return err
}

// finishCutCommit completes a commit that power cut short. The commit saves its committing
// stage in the record, then makes the new version the pool's default, and closes the record last, so a
// record still open, with that stage, whose dataset is both running and the default means the steps
// between were not all done: the mark, the floor, the trial entry and the menus. They are all safe to
// do again. A trial in progress has not moved the default, so it is never taken for this. Nor is a
// pending version chosen at the menu with the default moved to it by hand: no commit started, so the
// record has no committing stage, and it stays pending until it is kept or reverted (A-2912).
func (u *Updater) finishCutCommit(rec *trial.Record, running string) error {
	if rec.Dataset != running || (rec.Result != "" && rec.Result != trial.ResultCommitted) {
		return nil
	}
	if rec.Result == "" && !rec.Has(trial.StageCommitting) {
		return nil
	}
	if def, err := u.ZFS.Bootfs(); err != nil || def != running {
		return nil
	}
	u.logf("the commit of %s was cut short: finishing it", rec.ToVersion)
	var errs []error
	errs = append(errs, u.bem().Commit(rec.BE))
	newMenu, menuSHA := "", ""
	if p, _ := u.loadPrepared(); p != nil && p.BE == rec.BE {
		newMenu, menuSHA = p.ZBM, p.ZBMSHA256
		if menuSHA == "" {
			menuSHA = p.Manifest["zbm-sha256"]
		}
		errs = append(errs, u.P.RaiseFloor(p.Manifest["security-floor"]))
	}
	errs = append(errs, efi.EndTrial(u.FW), u.resetTrialMenus(newMenu, menuSHA), u.P.Clear("update-trial"))
	err := errors.Join(errs...)
	if err != nil {
		u.logf("finishing the commit of %s: %v", rec.ToVersion, err)
	}
	rec.Result, rec.Reason = trial.ResultCommitted, ""
	if rec.Ended.IsZero() {
		rec.Ended = u.Now().UTC()
	}
	return err
}

// BootReport runs at every boot, before the core: it removes anything left half-made, and if
// there's a trial record for a trial that isn't this boot, says what happened, marks the boot
// environment failed, takes the trial entry out of BootOrder, makes TRIAL.EFI a copy of the normal
// menu, and raises the alarm (09-updates.md, step 7).
func (u *Updater) BootReport(ctx context.Context) (trial.Outcome, error) {
	bem := u.bem()
	u.releaseMounts(true)
	if gone, err := bem.CleanInterrupted(); err != nil {
		u.logf("couldn't remove a boot environment left half-made: %v", err)
	} else if len(gone) > 0 {
		u.logf("removed %s, left half-made by an interrupted update", strings.Join(gone, ", "))
	}
	running, err := u.P.Running()
	if err != nil {
		return trial.Outcome{}, err
	}
	rec, err := u.store().Load()
	var cutErr error
	if err == nil {
		cutErr = u.finishCutCommit(rec, running)
	}
	u.seedFloor(running)
	if errors.Is(err, trial.ErrNoRecord) {
		u.resetStrayTrialMenus()
		// With no trial open, the trial entry is out of BootOrder at every boot: the reference box's
		// firmware puts it back at each boot after a trial took it out (A-1953). It writes only when the
		// entry is there.
		if err := efi.EndTrial(u.FW); err != nil {
			u.logf("couldn't take the trial entry out of BootOrder: %v", err)
		}
		// A preparation that outlived its commit (a power cut between the record's close and the
		// file's removal) names the running version, and blocks every install.
		if p, _ := u.loadPrepared(); p != nil && bootenv.Dataset(p.BE) == running {
			u.logf("removed the record of %s's preparation: it is the version running", p.Version)
			if err := u.savePrepared(nil); err != nil {
				u.logf("couldn't remove it: %v", err)
			}
		}
		return trial.Outcome{None: true}, nil
	}
	if err != nil {
		return trial.Outcome{}, err
	}
	exists, lerr := u.ZFS.Lookup(rec.Dataset)
	if lerr != nil {
		// Not known is not "gone": the record stays open, and the report runs again at the next boot.
		return trial.Outcome{}, fmt.Errorf("couldn't tell whether %s is on the box, so the trial's record is left open: %w", rec.Dataset, lerr)
	}
	state := ""
	if exists {
		var serr error
		if state, serr = u.ZFS.Get(rec.Dataset, bootenv.PropTrial); serr != nil {
			return trial.Outcome{}, fmt.Errorf("couldn't read the state of %s, so the trial's record is left open: %w", rec.Dataset, serr)
		}
	}
	o := trial.Assess(rec, trial.Boot{Running: running, TrialExists: exists, TrialState: state, WatchdogReset: u.P.WatchdogReset(u.P.ProvedWatchdog(u.Sys.BoardID())), Unclean: u.P.Unclean()})
	if o.None {
		return o, nil
	}
	var errs []error
	errs = append(errs, cutErr)
	if rec.Result != trial.ResultCommitted {
		if exists && state == bootenv.Pending {
			errs = append(errs, bem.SetState(rec.BE, bootenv.Failed, o.Reason))
		}
		errs = append(errs, efi.EndTrial(u.FW), u.resetTrialMenus("", ""))
	}
	if o.Severity != "info" {
		errs = append(errs, u.P.Raise(Alarm{Kind: "update-trial", Severity: o.Severity, Detail: o.Reason, Time: u.Now().UTC()}))
	}
	if rec.Result == "" {
		rec.Result, rec.Reason = o.Result, o.Reason
	}
	if rec.Ended.IsZero() {
		rec.Ended = u.Now().UTC()
	}
	errs = append(errs, u.store().Save(rec), u.store().Close(rec))
	_ = u.savePrepared(nil)
	// The record is closed, so no version waits for keep or revert: the alarm that said so goes.
	errs = append(errs, u.P.Clear(KindUnconfirmed))
	return o, errors.Join(errs...)
}

// Retain removes previous versions beyond keep, never the running, the default, a pinned one or
// one not yet tried.
func (u *Updater) Retain(keep int) ([]string, error) {
	running, err := u.P.Running()
	if err != nil {
		return nil, err
	}
	bem := u.bem()
	bes, err := bem.List(running)
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, v := range bootenv.RetentionVictims(bes, keep) {
		if _, err := bem.Remove(v.Name, running); err != nil {
			return gone, fmt.Errorf("removing %s: %w", v.Name, err)
		}
		_ = os.RemoveAll(filepath.Join(u.P.Staging, v.Name))
		_ = os.Remove(u.P.state(filepath.Join(manifestDir, v.Name)))
		gone = append(gone, v.Name)
	}
	return gone, nil
}

// Activate boots a retained version next: through a trial by default, so an old version that no
// longer boots comes back by itself (M10's audit), or straight away with trial=false.
func (u *Updater) Activate(ctx context.Context, name string, viaTrial bool, o Options) error {
	running, err := u.P.Running()
	if err != nil {
		return err
	}
	bem := u.bem()
	ds := bootenv.Dataset(name)
	if !u.ZFS.Exists(ds) {
		return fmt.Errorf("no boot environment %s", name)
	}
	if ds == running {
		return fmt.Errorf("%s is the one running", name)
	}
	st, _ := bem.State(name)
	// A version still being made, prepared or armed has not been booted: it has its own way in
	// (fw-update arm), and its config clone is as old as its preparation.
	if st == bootenv.Preparing || st == bootenv.Prepared || st == bootenv.Pending {
		return fmt.Errorf("%s is %s, not a retained version: arm it with fw-update arm, or discard it", name, st)
	}
	if p, _ := u.loadPrepared(); p != nil && p.BE != name {
		return fmt.Errorf("%s is prepared and not yet armed: arm or discard it before activating %s", p.BE, name)
	}
	if st == bootenv.Failed && !o.Force {
		why, _ := u.ZFS.Get(ds, bootenv.PropReason)
		return fmt.Errorf("%s failed its trial (%s): say force=yes to try it anyway", name, why)
	}
	if rec, err := u.store().Load(); err == nil && rec.Result == "" {
		return fmt.Errorf("E-UPDATE-BUSY: an update to %s is armed or on trial", rec.ToVersion)
	}
	if !u.ZFS.Exists(bootenv.Config(name)) {
		return fmt.Errorf("%s has no config of its own", name)
	}
	// Going back to a retained version below the security floor is going below it as much as
	// installing an old file is (A-810).
	version, _ := u.ZFS.Get(ds, bootenv.PropVersion)
	ov, err := u.belowFloor(version, o, "activate")
	if err != nil {
		return err
	}
	if ov == nil {
		floor, ferr := u.P.Floor()
		fe := ""
		if ferr != nil {
			fe = ferr.Error()
		}
		if r := preflight.FloorRow(version, floor, fe, false); r.Status == preflight.Fail {
			return fmt.Errorf("%s %s: version %s (needs %s)", r.Code, name, r.Value, r.Threshold)
		}
	} else if err := u.recordOverride(ov); err != nil {
		return err
	}
	if !viaTrial {
		if err := u.ZFS.SetBootfs(ds); err != nil {
			return err
		}
		return u.ZFS.Sync()
	}
	counter, _ := u.ZFS.Get(ds, bootenv.PropCounter)
	n, _ := strconv.Atoi(counter)
	was, _ := u.ZFS.Get(ds, bootenv.PropReason)
	// The pool row alone, as install reads it: a degraded mirror is acknowledged here or the trial
	// can never pass it.
	facts, ferr := u.Sys.Facts(ctx)
	if ferr != nil {
		return fmt.Errorf("the pool could not be read: %w", ferr)
	}
	rows := []preflight.Row{preflight.PoolRow(facts.PoolState)}
	acks := append(append([]string{}, o.Acks...), u.P.Acked()...)
	if bl := preflight.Blocking(rows, acks); len(bl) > 0 {
		return &Refusal{Rows: rows, Blocking: bl}
	}
	p := &Prepared{BE: name, From: filepath.Base(running), Version: version, Counter: n, By: o.By, How: "activate",
		Rows: rows, Acks: acks, Reused: true, WasState: st, WasReason: was}
	// The record goes first: a power cut between the two writes leaves a record that a cancel reads, not
	// a mark that nothing names.
	if err := u.savePrepared(p); err != nil {
		return err
	}
	if err := bem.SetState(name, bootenv.Prepared, ""); err != nil {
		_ = u.savePrepared(nil)
		return err
	}
	return u.armReused(ctx, p, o)
}

// Retry arms a version that failed its trial again, after saying why it failed: the config is
// cloned again from the running one, preflight runs again on the release's manifest as it was kept,
// and the trial is armed. say is told the reason first, before anything changes.
func (u *Updater) Retry(ctx context.Context, name string, o Options, say func(string)) error {
	running, err := u.P.Running()
	if err != nil {
		return err
	}
	ds := bootenv.Dataset(name)
	if !u.ZFS.Exists(ds) {
		return fmt.Errorf("no boot environment %s", name)
	}
	if ds == running {
		return fmt.Errorf("%s is the one running", name)
	}
	st, _ := u.bem().State(name)
	if st != bootenv.Failed {
		return fmt.Errorf("E-UPDATE-STATE: %s is %s, not a version that failed its trial", name, firstNonEmpty(st, "untried"))
	}
	if rec, err := u.store().Load(); err == nil && rec.Result == "" {
		return fmt.Errorf("E-UPDATE-BUSY: an update to %s is armed or on trial", rec.ToVersion)
	}
	if p, _ := u.loadPrepared(); p != nil {
		return fmt.Errorf("E-UPDATE-BUSY: %s is prepared and not yet armed: arm it or cancel it first", p.BE)
	}
	why, _ := u.ZFS.Get(ds, bootenv.PropReason)
	b, err := os.ReadFile(u.P.state(filepath.Join(manifestDir, name)))
	if err != nil {
		return fmt.Errorf("E-UPDATE-STATE: this box has no record of the release %s was made from (%v): install the release file again", name, err)
	}
	m, err := release.ParseManifest(b)
	if err != nil {
		return fmt.Errorf("the kept manifest of %s can't be read: %w", name, err)
	}
	if say != nil {
		say(fmt.Sprintf("%s failed its trial: %s", name, firstNonEmpty(why, "no reason was kept")))
	}
	rows, err := u.preflight(ctx, m, o, false)
	if err != nil {
		return err
	}
	acks := append(append([]string{}, o.Acks...), u.P.Acked()...)
	if bl := preflight.Blocking(rows, acks); len(bl) > 0 {
		return &Refusal{Rows: rows, Blocking: bl}
	}
	if !u.ZFS.Exists(bootenv.Config(name)) {
		return fmt.Errorf("%s has no config of its own", name)
	}
	p := &Prepared{BE: name, From: filepath.Base(running), Manifest: manifestMap(m), Version: m.Version, Counter: m.Counter, Rows: rows, Acks: acks,
		By: o.By, How: "retry", Source: o.Source, Reclone: true, Reused: true, WasState: st, WasReason: why}
	if m.ZBMIncluded {
		// The release's boot menu is still staged: the retry trials and commits it as the first try did.
		p.ZBM, p.ZBMSHA256 = filepath.Join(u.P.Staging, name, "zfsbootmenu.efi"), m.ZBMSHA256
		if _, err := readMenu(p.ZBM, p.ZBMSHA256); err != nil {
			return fmt.Errorf("%w: install the release file again", err)
		}
	}
	if err := u.savePrepared(p); err != nil {
		return err
	}
	if err := u.bem().SetState(name, bootenv.Prepared, ""); err != nil {
		_ = u.savePrepared(nil)
		return err
	}
	return u.armReused(ctx, p, o)
}

// Remove removes a boot environment, promoting what depends on its config (bootenv.Remove).
func (u *Updater) Remove(name, running string) (bootenv.RemovePlan, error) {
	// A version an install has prepared, or scheduled, is not on the box for removal: the arm that follows
	// would fail on the missing dataset.
	if p, _ := u.loadPrepared(); p != nil && p.BE == name {
		return bootenv.RemovePlan{Name: name}, fmt.Errorf("E-UPDATE-BUSY: %s is prepared for an update that is not yet armed: cancel the update first", name)
	}
	plan, err := u.bem().Remove(name, running)
	if err == nil {
		_ = os.RemoveAll(filepath.Join(u.P.Staging, name))
		_ = os.Remove(u.P.state(filepath.Join(manifestDir, name)))
	}
	return plan, err
}

// Pin keeps a boot environment whatever retention says.
func (u *Updater) Pin(name string, on bool) error { return u.bem().Pin(name, on) }

// Note sets the label of a boot environment.
func (u *Updater) Note(name, text string) error { return u.bem().SetNote(name, text) }

// readMenu reads a staged boot menu and checks it against the hash the signed manifest gave.
// No hash is a refusal, so a record from before the hash was kept can't write an unchecked menu.
func readMenu(path, want string) ([]byte, error) {
	if want == "" {
		return nil, errors.New("E-UPDATE-PAYLOAD: no hash is kept for the release's boot menu, so it isn't written: prepare the update again")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("E-UPDATE-PAYLOAD: the release's boot menu: %w", err)
	}
	if efi.SHA256(b) != want {
		return nil, errors.New("E-UPDATE-PAYLOAD: the release's boot menu isn't the one its manifest names")
	}
	return b, nil
}

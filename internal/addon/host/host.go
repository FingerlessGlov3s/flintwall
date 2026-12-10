// Package host installs, upgrades, reverts and removes addons, and keeps their records: the
// approval, the uid, the signer, the schema and the files' index. It runs nothing itself; the
// supervisor does. ZFS work goes through an interface, so every path is tested against a fake
// (stage 7 of the M9 plan).
package host

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/addon/sandbox"
	"flintwall.org/flintwall/internal/schema"
)

// ZFS is what the host asks of ZFS.
type ZFS interface {
	// Create makes a dataset with properties, mounted at its default place.
	Create(ds string, props map[string]string) error
	Snapshot(ds, name string) error
	Rollback(ds, name string) error
	DestroySnapshot(ds, name string) error
	Destroy(ds string) error
	Set(ds, prop, value string) error
	Exists(ds string) bool
	HasSnapshot(ds, name string) bool
	// Mountpoint is where the dataset is mounted.
	Mountpoint(ds string) string
}

// Datasets places an addon's packages and data (audit: "Where packages live").
type Datasets struct {
	Pkg  string // zroot/data/addon-pkg
	Data string // zroot/data/addon
}

// Record is what the host keeps for one installed addon, on the state dataset.
type Record struct {
	Name      string          `json:"name"`
	Publisher string          `json:"publisher"`
	Version   string          `json:"version"`
	Previous  string          `json:"previous,omitempty"` // kept for revert
	UID       int             `json:"uid"`
	Signer    pkg.Signer      `json:"signer"`
	Approved  string          `json:"approved"` // the approval hash the operator gave (Package.ApprovalHash), at install and at upgrade
	Installed time.Time       `json:"installed"`
	Manifest  json.RawMessage `json:"manifest"`
	Index     string          `json:"index"`
	// PrevManifest and PrevIndex are the previous version's, for a revert.
	PrevManifest json.RawMessage `json:"prev-manifest,omitempty"`
	PrevIndex    string          `json:"prev-index,omitempty"`
	PrevApproved string          `json:"prev-approved,omitempty"`
	// PrevSigner is the previous version's signer, put back by a revert.
	PrevSigner *pkg.Signer `json:"prev-signer,omitempty"`
	// Upgrading is set from an upgrade's start until its verdict, so a reboot mid-upgrade still
	// reverts a version that never proved healthy.
	Upgrading bool `json:"upgrading,omitempty"`

	m *manifest.Manifest
}

// Parsed is the record's manifest, parsed.
func (r *Record) Parsed() *manifest.Manifest { return r.m }

// Host is the addon store.
type Host struct {
	mu   sync.Mutex
	dir  string // on the state dataset: one <name>.json per addon, uids.json and kept.json
	zfs  ZFS
	ds   Datasets
	now  func() time.Time
	recs map[string]*Record
	// bad are the records set aside: the file is kept as it is, the addon is not installed as far as the
	// core goes, and its config rows are carried unread.
	bad map[string]string
	// damaged is who the data of a set-aside addon belongs to, where its damaged record still says: the
	// publisher and the signer. An install of the same name from the same publisher and key keeps the data.
	damaged map[string]keptData
	uids map[string]int
	// kept is who owned each uninstalled addon's retained data.
	kept  map[string]keptData
	quota string
	// chown gives a path to a user: os.Lchown on Linux, replaced in tests.
	chown func(path string, uid, gid int) error
}

// SetChown replaces how a data directory is given to its addon's user (os.Lchown by default). It is for
// tests of something else that installs an addon, which run without the right to chown; the daemon never
// calls it.
func (h *Host) SetChown(f func(path string, uid, gid int) error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.chown = f
}

// Open reads the store. A record that doesn't parse, or whose manifest doesn't, is set aside and not
// installed: the core starts without it, with an alarm, and its config rows are carried unread until it
// is repaired. A store that can't be read at all is still a failure.
func Open(dir string, z ZFS, ds Datasets, now func() time.Time) (*Host, error) {
	h := &Host{dir: dir, zfs: z, ds: ds, now: now, recs: map[string]*Record{}, bad: map[string]string{}, damaged: map[string]keptData{}, uids: map[string]int{}, kept: map[string]keptData{}, quota: "256M", chown: defaultChown}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, "uids.json")); err == nil {
		if err := json.Unmarshal(b, &h.uids); err != nil {
			return nil, fmt.Errorf("addon uids: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if b, err := os.ReadFile(filepath.Join(dir, keptFile)); err == nil {
		if err := json.Unmarshal(b, &h.kept); err != nil {
			return nil, fmt.Errorf("addon kept data: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasSuffix(n, ".json") || n == "uids.json" || n == keptFile {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			return nil, err
		}
		name := strings.TrimSuffix(n, ".json")
		var r Record
		if err := json.Unmarshal(b, &r); err != nil {
			h.bad[name] = fmt.Sprintf("its record %s does not parse: %v", n, err)
			// A field of the wrong type leaves the rest read: who it belonged to may still be there. A
			// record that is not JSON at all says nothing.
			var te *json.UnmarshalTypeError
			if errors.As(err, &te) && r.Name == name {
				h.rememberOwner(name, r.Publisher, r.Signer)
			}
			continue
		}
		if r.m, err = manifest.Parse(r.Manifest); err != nil {
			h.bad[name] = fmt.Sprintf("its manifest does not parse: %v", err)
			if r.Name == name {
				h.rememberOwner(name, r.Publisher, r.Signer)
			}
			continue
		}
		if r.Name != name {
			h.bad[name] = fmt.Sprintf("its record %s names the addon %q", n, r.Name)
			continue
		}
		h.recs[r.Name] = &r
	}
	return h, nil
}

// Installed lists the records, by name.
func (h *Host) Installed() []Record {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]Record, 0, len(h.recs))
	for _, r := range h.recs {
		out = append(out, *r)
	}
	slices.SortFunc(out, func(a, b Record) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Get returns one record.
func (h *Host) Get(name string) (Record, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.recs[name]
	if !ok {
		return Record{}, false
	}
	return *r, true
}

// Objects returns every installed addon's schema objects, for the registry built at boot step 3,
// whether or not the addon runs. An addon whose objects can't be built is set aside, as one whose
// record doesn't parse is.
func (h *Host) Objects() ([]*schema.Object, error) {
	var out []*schema.Object
	for _, r := range h.Installed() {
		objs, err := r.m.SchemaObjects()
		if err != nil {
			h.SetAside(r.Name, "its objects can't be built: "+err.Error())
			continue
		}
		out = append(out, objs...)
	}
	return out, nil
}

// ObjectsOf is one addon's objects, or why they can't be built.
func (h *Host) ObjectsOf(name string) ([]*schema.Object, error) {
	r, ok := h.Get(name)
	if !ok {
		return nil, fmt.Errorf("addon %s isn't installed", name)
	}
	return r.m.SchemaObjects()
}

// SetAside takes an installed addon out of the installed set, for a reason the operator is told. Its
// record file stays where it is.
func (h *Host) SetAside(name, why string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if r, ok := h.recs[name]; ok {
		h.rememberOwner(name, r.Publisher, r.Signer)
	}
	delete(h.recs, name)
	h.bad[name] = why
}

// rememberOwner keeps who a set-aside addon's data belongs to, when its record says it: a publisher and a
// signer (a key, or that it was unsigned). Must hold mu, or be in Open.
func (h *Host) rememberOwner(name, publisher string, s pkg.Signer) {
	if publisher != "" && (s.Unsigned || s.KeyID != "" || s.KeyHash != "") {
		h.damaged[name] = keptData{Publisher: publisher, Signer: s}
	}
}

// IsSetAside reports whether an addon of that name is set aside.
func (h *Host) IsSetAside(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	_, ok := h.bad[name]
	return ok
}

// SetAsideRecord is a set-aside addon: its name and why.
type SetAsideRecord struct{ Name, Why string }

// Unreadable lists the addons set aside, by name.
func (h *Host) Unreadable() []SetAsideRecord {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]SetAsideRecord, 0, len(h.bad))
	for n, w := range h.bad {
		out = append(out, SetAsideRecord{n, w})
	}
	slices.SortFunc(out, func(a, b SetAsideRecord) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// Preview is what install and upgrade show before approval.
type Preview struct {
	Name, Publisher, Version string
	Signer                   pkg.Signer
	// Items are every capability. Added are those an upgrade asks for beyond the installed one's.
	Items, Added []string
	Hash         string
	Description  string
	License      string
	Homepage     string
	Source       string
	Changelog    string
	Warnings     []string
	// ReplacesData is set when the addon's name has data kept from a different publisher or signer
	// (or from one the box can't name): installing destroys it, and needs replace-data (A-1120).
	ReplacesData bool
	// KeyChange is set when the addon's name has data kept by the same publisher under a different
	// signing key: a key rotation. The data is kept, and the install needs accept-key-change (A-1330).
	KeyChange *KeyChange
	// NeedsApproval is false for an upgrade asking for nothing new.
	NeedsApproval bool
}

// KeyChange is a signing key that differs from the one the kept data was last installed under, both
// as key fingerprints (ids) the operator can check against what the publisher announced.
type KeyChange struct{ Old, New string }

// ErrKeyChanged says an install is signed by a different key than the kept data's, by the same
// publisher, and wasn't told the operator saw that. The message names both keys; it's wrapped.
var ErrKeyChanged = errors.New("the signing key has changed")

// InstallOpts are the operator's agreements on an install: ReplaceData to destroy data kept from a
// different publisher (or unsigned/signed change, or no record), AcceptKeyChange to go on after the
// same publisher's signing key changed (A-1330).
type InstallOpts struct{ ReplaceData, AcceptKeyChange bool }

// ErrReplaceData says an install would destroy another publisher's kept data and wasn't told to.
var ErrReplaceData = errors.New("this name has data kept from a different publisher or signer: installing replaces it, destroying that data; run install again with replace-data=yes to do so")

// ErrApproval says approve= didn't match what the package asks for.
var ErrApproval = errors.New("approval doesn't match the capabilities this package asks for")

func preview(p *pkg.Package) Preview {
	m := p.Manifest
	pv := Preview{Name: m.Name, Publisher: m.Publisher, Version: m.Version, Signer: p.Signer, Items: m.Capabilities.Items(),
		Hash: approvalHash(p), Description: m.Description, License: m.License, Homepage: m.Homepage, Source: m.Source,
		Changelog: m.Changelog, NeedsApproval: true}
	if w := manifest.AccountWarning(m.Capabilities.AccountItems()); w != "" {
		pv.Warnings = append(pv.Warnings, w)
	}
	// Two manifest keys are checked and acted on by nothing yet: said, not left to be believed.
	if len(m.Cache) > 0 {
		pv.Warnings = append(pv.Warnings, "it lists cache directories to leave out of backups, which this box does not do yet: they are backed up with the rest of its data")
	}
	if len(m.HA) > 0 {
		pv.Warnings = append(pv.Warnings, "it names what a standby does with its state (ha), which this box does not act on yet: nothing of it is replicated by that list")
	}
	if p.Signer.Unsigned {
		pv.Warnings = append(pv.Warnings, "unsigned: "+p.Signer.Why+". Its publisher name, "+p.Index.Publisher+", is not verified: anyone can claim it. It shows a permanent warning, and its install is in the audit log")
	}
	return pv
}

// approvalHash is what an install's or upgrade's approve= must be: the capability list, and the
// package itself, by its signer (or that it's unsigned), publisher and its signed index's hash. So an
// approval is for one package, not for any with the same list: a package swapped in the upload
// directory between preview and approval isn't installed by it (A-797).
func approvalHash(p *pkg.Package) string { return p.ApprovalHash() }

// sameKey says two signers are one key: by fingerprint when both have one, else by id (a record made
// before fingerprints were kept has only the id).
func sameKey(a, b pkg.Signer) bool {
	if a.KeyHash != "" && b.KeyHash != "" {
		return a.KeyHash == b.KeyHash
	}
	return a.KeyID == b.KeyID
}

// signerChanged says how an upgrade's signer differs from the installed version's, or "".
func signerChanged(was, now pkg.Signer) string {
	switch {
	case !was.Unsigned && now.Unsigned:
		return "unsigned, where the installed version was signed by key " + was.KeyID
	case was.Unsigned && !now.Unsigned:
		return "signed by key " + now.KeyID + ", where the installed version was unsigned"
	case was.Unsigned && now.Unsigned:
		// Nothing vouches for either package, so nothing ties this one to the installed one: it is a new
		// package to be approved as one, not an upgrade.
		return "unsigned, as the installed version is, so nothing ties it to that package"
	case !was.Unsigned && !sameKey(was, now):
		return "signed by key " + now.KeyID + ", not key " + was.KeyID + " as the installed version"
	}
	return ""
}

const keptFile = "kept.json"

// keptData is who a kept data dataset belonged to when its addon was uninstalled.
type keptData struct {
	Publisher string     `json:"publisher"`
	Signer    pkg.Signer `json:"signer"`
}

// keptVerdict says what installing p does to data kept under its name: replaces is true when the
// dataset exists and isn't recorded as the same publisher's with the same trust (signed or not), or
// has no record, so installing destroys it; keyChange is set when it is the same publisher, signed
// both times, by a different key: a rotation, which keeps the data. Must hold mu.
func (h *Host) keptVerdict(p *pkg.Package) (replaces bool, keyChange *KeyChange) {
	if !h.zfs.Exists(h.ds.Data + "/" + p.Manifest.Name) {
		return false, nil
	}
	k, ok := h.kept[p.Manifest.Name]
	if !ok {
		k, ok = h.damaged[p.Manifest.Name]
	}
	if !ok || k.Publisher != p.Index.Publisher || k.Signer.Unsigned != p.Signer.Unsigned {
		return true, nil
	}
	if !k.Signer.Unsigned && !sameKey(k.Signer, p.Signer) {
		old, now := k.Signer.KeyID, p.Signer.KeyID
		if old == now { // one id, two keys: the fingerprints are what differ
			old, now = old+" (key "+k.Signer.KeyHash+")", now+" (key "+p.Signer.KeyHash+")"
		}
		return false, &KeyChange{Old: old, New: now}
	}
	return false, nil
}

// saveKept must hold mu.
func (h *Host) saveKept() error {
	b, _ := json.MarshalIndent(h.kept, "", "  ")
	return writeAtomic(filepath.Join(h.dir, keptFile), b)
}

// Install checks a package and, given the hash of what it asks for, installs it. Without approve,
// it returns the preview and changes nothing. It doesn't start the addon. It refuses to take over
// data kept from another publisher; InstallReplacing is the call that destroys it.
func (h *Host) Install(p *pkg.Package, approve string, platform string) (Preview, error) {
	return h.InstallReplacing(p, approve, platform, false)
}

// InstallReplacing is Install, where replaceData says the operator agreed to destroy data kept from
// a different publisher or signer under the same addon name. Without it such an install is
// refused, so a script that doesn't know fails closed; the preview says it beforehand.
func (h *Host) InstallReplacing(p *pkg.Package, approve string, platform string, replaceData bool) (Preview, error) {
	return h.InstallWith(p, approve, platform, InstallOpts{ReplaceData: replaceData})
}

// InstallWith is Install with the operator's agreements. A different signing key from the same
// publisher keeps the data but is refused without AcceptKeyChange, with both keys named, as a package
// manager stops on a repository whose signing key changed (A-1330).
func (h *Host) InstallWith(p *pkg.Package, approve string, platform string, o InstallOpts) (Preview, error) {
	replaceData := o.ReplaceData
	pv := preview(p)
	h.mu.Lock()
	defer h.mu.Unlock()
	m := p.Manifest
	if _, ok := h.recs[m.Name]; ok {
		return pv, fmt.Errorf("%s is installed already: use upgrade", m.Name)
	}
	if err := checkPlatform(m, platform); err != nil {
		return pv, err
	}
	replaces, kc := h.keptVerdict(p)
	if kc != nil {
		pv.KeyChange = kc
		pv.Warnings = append(pv.Warnings, "the signing key has changed: the data kept under the name "+m.Name+" was installed from publisher "+p.Index.Publisher+" signed by key "+kc.Old+", and this package is signed by key "+kc.New+". The data is kept. Check the new key with the publisher before you go on; install again with accept-key-change=yes once you have")
	}
	if replaces {
		pv.ReplacesData = true
		pv.Warnings = append(pv.Warnings, "replaces another addon: data kept under the name "+m.Name+" belonged to a different publisher or signer (or to one the box has no record of), and installing destroys it. It is not handed to this package")
	}
	if approve == "" {
		return pv, nil
	}
	if approve != pv.Hash {
		return pv, ErrApproval
	}
	if replaces && !replaceData {
		return pv, ErrReplaceData
	}
	if kc != nil && !o.AcceptKeyChange {
		return pv, fmt.Errorf("%w: kept data of %s was signed by key %s and this package by key %s; check the new key with the publisher, then run install again with accept-key-change=yes", ErrKeyChanged, m.Name, kc.Old, kc.New)
	}
	if !h.zfs.Exists(h.ds.Pkg) {
		// Root's, read-only to addons through their bind mount; what's in it runs, nothing setuid.
		if err := h.zfs.Create(h.ds.Pkg, map[string]string{"setuid": "off", "devices": "off"}); err != nil {
			return pv, err
		}
	}
	uid, err := h.uidFor(m.Name)
	if err != nil {
		return pv, err
	}
	if err := h.writeFiles(p); err != nil {
		return pv, err
	}
	data := h.ds.Data + "/" + m.Name
	if replaces {
		if err := h.zfs.Destroy(data); err != nil {
			return pv, fmt.Errorf("the kept data of the addon this replaces couldn't be destroyed: %w", err)
		}
	}
	if !h.zfs.Exists(data) {
		quota := m.DataQuota
		if quota == "" {
			quota = h.quota
		}
		// Nothing the addon writes can be run, made setuid or be a device (audit).
		if err := h.zfs.Create(data, map[string]string{"exec": "off", "setuid": "off", "devices": "off", "quota": quota}); err != nil {
			return pv, err
		}
	}
	if err := h.prepareData(m.Name, uid); err != nil {
		return pv, err
	}
	r := &Record{Name: m.Name, Publisher: m.Publisher, Version: m.Version, UID: uid, Signer: p.Signer, Approved: pv.Hash,
		Installed: h.now().UTC(), Manifest: p.Files["manifest.json"], Index: string(p.IndexBytes), m: m}
	if err := h.save(r); err != nil {
		return pv, err
	}
	h.recs[m.Name] = r
	delete(h.bad, m.Name) // an install over a record set aside repairs it
	delete(h.damaged, m.Name)
	if _, ok := h.kept[m.Name]; ok {
		delete(h.kept, m.Name)
		if err := h.saveKept(); err != nil {
			return pv, err
		}
	}
	return pv, nil
}

func checkPlatform(m *manifest.Manifest, platform string) error {
	if m.MinPlatform == "" {
		return nil
	}
	if platform == "" {
		// Nothing says what this box is, so nothing says it is new enough.
		return fmt.Errorf("%s needs Flintwall %s or later, and this box's version isn't known", m.Name, m.MinPlatform)
	}
	if CompareVersions(platform, m.MinPlatform) < 0 {
		return fmt.Errorf("%s needs Flintwall %s or later, and this is %s", m.Name, m.MinPlatform, platform)
	}
	return nil
}

// uidFor gives the addon's uid: the same one it had before, if it was ever installed, otherwise
// the next never used. Must hold mu.
func (h *Host) uidFor(name string) (int, error) {
	if u, ok := h.uids[name]; ok {
		return u, nil
	}
	next := sandbox.FirstUID
	for _, u := range h.uids {
		if u >= next {
			next = u + 1
		}
	}
	if next > 59999 {
		return 0, errors.New("no addon uids left")
	}
	h.uids[name] = next
	b, _ := json.MarshalIndent(h.uids, "", "  ")
	if err := writeAtomic(filepath.Join(h.dir, "uids.json"), b); err != nil {
		delete(h.uids, name)
		return 0, err
	}
	return next, nil
}

// PkgDir is where a version's files are, read-only to the addon.
func (h *Host) PkgDir(name, version string) string {
	return filepath.Join(h.zfs.Mountpoint(h.ds.Pkg), name, version)
}

// prune removes every version directory of an addon but the ones kept: the current and the previous
// on an upgrade, the one returned to on a revert, none on an uninstall. A directory left by an
// abandoned upgrade, or by one version too old to revert to, would otherwise stay on the packages
// dataset for good. It reports nothing: the directories are inert, and the next prune tries again.
func (h *Host) prune(name string, keep ...string) {
	parent := filepath.Dir(h.PkgDir(name, "x"))
	ents, err := os.ReadDir(parent)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !slices.Contains(keep, e.Name()) {
			os.RemoveAll(filepath.Join(parent, e.Name()))
		}
	}
	if len(keep) == 0 {
		os.Remove(parent)
	}
}

// PrepareData gives an installed addon's data directory to its uid, mode 0700, so it can write
// there and nobody else can read it. A new dataset's root is root's 0755, which the addon couldn't
// write (the lab's probe: data-writable failed with permission denied). The runner calls it before
// each start, so a dataset made another way, or before this, is put right too.
func (h *Host) PrepareData(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.recs[name]
	if !ok {
		return fmt.Errorf("%s isn't installed", name)
	}
	return h.prepareData(name, r.UID)
}

// prepareData must hold mu.
func (h *Host) prepareData(name string, uid int) error {
	dir := h.DataDir(name)
	if err := h.chown(dir, uid, uid); err != nil {
		return fmt.Errorf("its data directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("its data directory: %w", err)
	}
	return nil
}

// DataDir is the addon's data dataset's mountpoint.
func (h *Host) DataDir(name string) string { return h.zfs.Mountpoint(h.ds.Data + "/" + name) }

func (h *Host) writeFiles(p *pkg.Package) error {
	dir := h.PkgDir(p.Index.Name, p.Index.Version)
	// Staged beside the version directories under a name no version can have (they start with a digit),
	// not in "<version>.new", which is the directory of the installed version 1.0.0-a.new.
	tmp := filepath.Join(filepath.Dir(dir), ".staging-"+filepath.Base(dir))
	os.RemoveAll(tmp)
	for _, e := range p.Index.Entries {
		f := filepath.Join(tmp, filepath.FromSlash(e.Path))
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(f, p.Files[e.Path], os.FileMode(e.Mode)); err != nil {
			return err
		}
	}
	os.RemoveAll(dir)
	return os.Rename(tmp, dir)
}

// Verify checks a version's files on disk against its signed index, as the supervisor does
// before each start (audit: "Checked at each start").
func (h *Host) Verify(name string) error {
	r, ok := h.Get(name)
	if !ok {
		return fmt.Errorf("%s isn't installed", name)
	}
	ix, err := pkg.ParseIndex([]byte(r.Index))
	if err != nil {
		return err
	}
	dir := h.PkgDir(name, r.Version)
	return pkg.VerifyFiles(ix, func(p string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, filepath.FromSlash(p))) })
}

// Upgrade installs a new version beside the old, snapshots the data, and marks the record as
// upgrading until Settle or Revert. An upgrade asking for more needs approval of what's added; an
// older version needs allowDowngrade (audit: "Downgrade"). A signer removed from the trust store
// can't upgrade (A-335): the package read already refuses an untrusted signer.
func (h *Host) Upgrade(p *pkg.Package, approve string, allowDowngrade bool, platform string) (Preview, error) {
	pv := preview(p)
	h.mu.Lock()
	defer h.mu.Unlock()
	m := p.Manifest
	r, ok := h.recs[m.Name]
	if !ok {
		return pv, fmt.Errorf("%s isn't installed: use install", m.Name)
	}
	if r.Publisher != m.Publisher {
		return pv, fmt.Errorf("%s is %s's, and this package is %s's", m.Name, r.Publisher, m.Publisher)
	}
	if r.Upgrading {
		return pv, fmt.Errorf("%s is still proving %s healthy", m.Name, r.Version)
	}
	switch c := CompareVersions(m.Version, r.Version); {
	case c == 0:
		return pv, fmt.Errorf("%s %s is installed already", m.Name, m.Version)
	case c < 0 && !allowDowngrade:
		return pv, fmt.Errorf("%s %s is older than %s: downgrading needs allow-downgrade=yes", m.Name, m.Version, r.Version)
	case c < 0:
		pv.Warnings = append(pv.Warnings, "a downgrade: the data is rolled back to its snapshot from before "+r.Version+" if one exists")
	}
	if err := checkPlatform(m, platform); err != nil {
		return pv, err
	}
	pv.Added = manifest.Added(r.m.Capabilities, m.Capabilities)
	pv.NeedsApproval = len(pv.Added) > 0
	// The account warning belongs to an upgrade only when what it adds reaches the accounts, or when
	// another signer's code now holds that reach: the earlier approval was of the earlier signer.
	if w := manifest.AccountWarning(m.Capabilities.AccountItems()); w != "" && len(manifest.AccountLines(pv.Added)) == 0 && signerChanged(r.Signer, p.Signer) == "" {
		pv.Warnings = slices.DeleteFunc(pv.Warnings, func(s string) bool { return s == w })
	}
	// Who vouches for the code is part of the trust decision: a new signer, or none, is approved
	// whatever the list asks for (A-797).
	if why := signerChanged(r.Signer, p.Signer); why != "" {
		pv.NeedsApproval = true
		pv.Warnings = append(pv.Warnings, "a change of signer: this package is "+why)
	}
	if approve == "" && pv.NeedsApproval {
		return pv, nil
	}
	if pv.NeedsApproval && approve != pv.Hash {
		return pv, ErrApproval
	}
	if err := h.writeFiles(p); err != nil {
		return pv, err
	}
	data := h.ds.Data + "/" + m.Name
	if CompareVersions(m.Version, r.Version) < 0 && h.zfs.HasSnapshot(data, "pre-"+r.Version) {
		if err := h.zfs.Rollback(data, "pre-"+r.Version); err != nil {
			return pv, err
		}
	}
	// Before the new version runs, so a revert can put the data back as the old one left it.
	snap := "pre-" + m.Version
	h.zfs.DestroySnapshot(data, snap)
	if err := h.zfs.Snapshot(data, snap); err != nil {
		return pv, err
	}
	next := *r
	next.PrevManifest, next.PrevIndex, next.PrevApproved, next.Previous = r.Manifest, r.Index, r.Approved, r.Version
	prevSigner := r.Signer
	next.PrevSigner = &prevSigner
	next.Version, next.Manifest, next.Index, next.Signer, next.m = m.Version, p.Files["manifest.json"], string(p.IndexBytes), p.Signer, m
	next.Approved = pv.Hash
	next.Installed, next.Upgrading = h.now().UTC(), true
	if err := h.save(&next); err != nil {
		return pv, err
	}
	h.prune(m.Name, next.Version, next.Previous)
	h.recs[m.Name] = &next
	return pv, nil
}

// Settle ends an upgrade that proved healthy.
func (h *Host) Settle(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.recs[name]
	if !ok || !r.Upgrading {
		return nil
	}
	next := *r
	next.Upgrading = false
	if err := h.save(&next); err != nil {
		return err
	}
	h.recs[name] = &next
	return nil
}

// Revert returns to the previous version, rolling the data back to its snapshot from before the
// upgrade. Managed state isn't touched: it isn't the addon's to migrate (audit: "Upgrade and its
// data").
func (h *Host) Revert(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.recs[name]
	if !ok || r.Previous == "" {
		return fmt.Errorf("%s has no previous version to return to", name)
	}
	pm, err := manifest.Parse(r.PrevManifest)
	if err != nil {
		return err
	}
	if err := h.zfs.Rollback(h.ds.Data+"/"+name, "pre-"+r.Version); err != nil {
		return fmt.Errorf("rolling back %s's data: %w", name, err)
	}
	next := *r
	next.Version, next.Manifest, next.Index, next.Approved, next.m = r.Previous, r.PrevManifest, r.PrevIndex, r.PrevApproved, pm
	if r.PrevSigner != nil {
		next.Signer = *r.PrevSigner // the code that runs is the previous version's, and its signer is who vouched for it
	}
	next.Previous, next.PrevManifest, next.PrevIndex, next.PrevApproved, next.PrevSigner, next.Upgrading = "", nil, "", "", nil, false
	if err := h.save(&next); err != nil {
		return err
	}
	h.prune(name, next.Version)
	h.recs[name] = &next
	return nil
}

// ErrAccounts says a revert would bring back code that reaches the box's accounts, and the caller may not
// hold the whole box.
var ErrAccounts = errors.New("the previous version reaches the box's accounts")

// RevertInfo is what an operator's revert would bring back, as an upgrade's preview says what it adds.
type RevertInfo struct {
	// Version is the one it returns to.
	Version string
	// Added are the capabilities the previous version asks for beyond the running one's, AccountAdded the
	// ones among them that reach the accounts, and SignerChange says how its signer differs, or "".
	Added, AccountAdded []string
	SignerChange        string
	// NeedsApproval is true when any of those is not empty: a revert is code coming back that holds more
	// than the running code does, or whose signer is not the running one's. Hash is what approve= must be.
	NeedsApproval bool
	Hash          string
}

// RevertChecked is the operator's revert: Revert, held to what an upgrade is held to when it brings back
// more. It changes nothing and returns the preview when the return needs approval and approve
// is empty, and refuses a wrong one. done says whether it reverted. The automatic revert of an upgrade
// that never proved healthy is Revert, and asks nothing.
func (h *Host) RevertChecked(name, approve string, full bool) (info RevertInfo, done bool, err error) {
	h.mu.Lock()
	r, ok := h.recs[name]
	if !ok || r.Previous == "" {
		h.mu.Unlock()
		return info, false, fmt.Errorf("%s has no previous version to return to", name)
	}
	pm, perr := manifest.Parse(r.PrevManifest)
	if perr != nil {
		h.mu.Unlock()
		return info, false, perr
	}
	info.Version = r.Previous
	info.Added = manifest.Added(r.m.Capabilities, pm.Capabilities)
	info.AccountAdded = manifest.AccountLines(info.Added)
	if r.PrevSigner != nil {
		info.SignerChange = signerChanged(r.Signer, *r.PrevSigner)
	}
	info.NeedsApproval = len(info.Added) > 0 || info.SignerChange != ""
	info.Hash = r.PrevApproved
	if info.Hash == "" {
		sum := sha256.Sum256([]byte(string(r.PrevManifest) + " " + r.PrevIndex))
		info.Hash = hex.EncodeToString(sum[:])
	}
	h.mu.Unlock()
	if len(info.AccountAdded) > 0 && !full {
		return info, false, ErrAccounts
	}
	if info.NeedsApproval {
		if approve == "" {
			return info, false, nil
		}
		if approve != info.Hash {
			return info, false, ErrApproval
		}
	}
	if err := h.Revert(name); err != nil {
		return info, false, err
	}
	return info, true, nil
}

// PreviousManifest is the manifest revert would return to, or an error when there is none.
func (h *Host) PreviousManifest(name string) (*manifest.Manifest, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.recs[name]
	if !ok || r.Previous == "" {
		return nil, fmt.Errorf("%s has no previous version to return to", name)
	}
	return manifest.Parse(r.PrevManifest)
}

// Uninstall removes an addon. It's refused while its config objects exist. Data is kept unless
// purge. The caller clears every managed value and published row of the addon first, whatever
// on-release says (audit: "Values kept after uninstall"). The uid stays reserved.
func (h *Host) Uninstall(name string, purge bool, hasConfig bool) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	r, ok := h.recs[name]
	if !ok {
		if _, aside := h.bad[name]; aside {
			return h.uninstallSetAside(name, purge, hasConfig)
		}
		return fmt.Errorf("%s isn't installed", name)
	}
	if hasConfig {
		return fmt.Errorf("%s still has config under %s: remove it and commit first", name, r.m.Root())
	}
	if err := os.Remove(filepath.Join(h.dir, name+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	delete(h.recs, name)
	h.prune(name)
	if purge {
		if err := h.zfs.Destroy(h.ds.Data + "/" + name); err != nil {
			// Kept data stays attributed to who had it.
			h.kept[name] = keptData{Publisher: r.Publisher, Signer: r.Signer}
			h.saveKept()
			return fmt.Errorf("%s is uninstalled, and its data couldn't be destroyed: %w", name, err)
		}
		delete(h.kept, name)
		return h.saveKept()
	}
	// The data stays, and so does who it belonged to: a different publisher's package under this name
	// is not handed it.
	h.kept[name] = keptData{Publisher: r.Publisher, Signer: r.Signer}
	return h.saveKept()
}

// uninstallSetAside removes an addon set aside: its damaged record goes, its packages go, and its data is
// kept for whoever the record said it belonged to, or destroyed with purge. A record that says nothing
// leaves the data attributed to no one, so only an install with replace-data takes the name over, as before
// Must hold mu.
func (h *Host) uninstallSetAside(name string, purge, hasConfig bool) error {
	if hasConfig {
		return fmt.Errorf("%s still has config under /addon/%s: remove it and commit first", name, name)
	}
	if err := os.Remove(filepath.Join(h.dir, name+".json")); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	owner, known := h.damaged[name]
	delete(h.bad, name)
	delete(h.damaged, name)
	h.prune(name)
	if purge {
		if err := h.zfs.Destroy(h.ds.Data + "/" + name); err != nil {
			if known {
				h.kept[name] = owner
				h.saveKept()
			}
			return fmt.Errorf("%s is uninstalled, and its data couldn't be destroyed: %w", name, err)
		}
		delete(h.kept, name)
		return h.saveKept()
	}
	if known {
		h.kept[name] = owner
		return h.saveKept()
	}
	return nil
}

// SetQuota applies /system/addon data-quota.
func (h *Host) SetQuota(name, quota string) error {
	return h.zfs.Set(h.ds.Data+"/"+name, "quota", quota)
}

func (h *Host) save(r *Record) error {
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return writeAtomic(filepath.Join(h.dir, r.Name+".json"), b)
}

func writeAtomic(p string, b []byte) error {
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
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

// CompareVersions compares major.minor.patch[-suffix], a suffix sorting before its release.
func CompareVersions(a, b string) int {
	pa, sa, _ := strings.Cut(a, "-")
	pb, sb, _ := strings.Cut(b, "-")
	na, nb := strings.Split(pa, "."), strings.Split(pb, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(na) {
			x, _ = strconv.Atoi(na[i])
		}
		if i < len(nb) {
			y, _ = strconv.Atoi(nb[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case sa == sb:
		return 0
	case sa == "":
		return 1
	case sb == "":
		return -1
	}
	return bytes.Compare([]byte(sa), []byte(sb))
}

// DeclareListeners gives a registry the local ports every installed addon's manifest declares in
// network.listen, whether or not the addon runs: the core's port-map check refuses them while the
// addon is enabled (A-2491).
func (h *Host) DeclareListeners(reg *schema.Registry) {
	for _, r := range h.Installed() {
		reg.DeclareListeners(r.m.Owner(), r.m.Listeners())
	}
}

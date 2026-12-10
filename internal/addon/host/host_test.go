package host

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/update/sign"
)

// fakeZFS keeps datasets as directories, and snapshots as copies of their files, and refuses what
// ZFS refuses: a rollback to a snapshot that isn't there.
type fakeZFS struct {
	root  string
	props map[string]map[string]string
	snaps map[string]map[string]map[string][]byte // ds -> snap -> file -> bytes
	order map[string][]string
}

func newZFS(root string) *fakeZFS {
	return &fakeZFS{root: root, props: map[string]map[string]string{}, snaps: map[string]map[string]map[string][]byte{}, order: map[string][]string{}}
}

func (z *fakeZFS) Mountpoint(ds string) string { return filepath.Join(z.root, filepath.FromSlash(ds)) }
func (z *fakeZFS) Exists(ds string) bool       { _, ok := z.props[ds]; return ok }
func (z *fakeZFS) Create(ds string, p map[string]string) error {
	if z.Exists(ds) {
		return errors.New("exists")
	}
	z.props[ds] = p
	return os.MkdirAll(z.Mountpoint(ds), 0o755)
}
func (z *fakeZFS) files(ds string) map[string][]byte {
	out := map[string][]byte{}
	filepath.Walk(z.Mountpoint(ds), func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			b, _ := os.ReadFile(p)
			rel, _ := filepath.Rel(z.Mountpoint(ds), p)
			out[rel] = b
		}
		return nil
	})
	return out
}
func (z *fakeZFS) Snapshot(ds, name string) error {
	if !z.Exists(ds) {
		return errors.New("no dataset " + ds)
	}
	if z.snaps[ds] == nil {
		z.snaps[ds] = map[string]map[string][]byte{}
	}
	if _, ok := z.snaps[ds][name]; ok {
		return errors.New("snapshot exists")
	}
	z.snaps[ds][name] = z.files(ds)
	z.order[ds] = append(z.order[ds], name)
	return nil
}
func (z *fakeZFS) HasSnapshot(ds, name string) bool { _, ok := z.snaps[ds][name]; return ok }
func (z *fakeZFS) Rollback(ds, name string) error {
	s, ok := z.snaps[ds][name]
	if !ok {
		return errors.New("no snapshot " + name)
	}
	os.RemoveAll(z.Mountpoint(ds))
	os.MkdirAll(z.Mountpoint(ds), 0o755)
	for f, b := range s {
		os.MkdirAll(filepath.Dir(filepath.Join(z.Mountpoint(ds), f)), 0o755)
		os.WriteFile(filepath.Join(z.Mountpoint(ds), f), b, 0o644)
	}
	// zfs rollback -r: later snapshots go.
	for i, n := range z.order[ds] {
		if n == name {
			for _, later := range z.order[ds][i+1:] {
				delete(z.snaps[ds], later)
			}
			z.order[ds] = z.order[ds][:i+1]
			break
		}
	}
	return nil
}
func (z *fakeZFS) DestroySnapshot(ds, name string) error {
	delete(z.snaps[ds], name)
	return nil
}
func (z *fakeZFS) Destroy(ds string) error {
	delete(z.props, ds)
	return os.RemoveAll(z.Mountpoint(ds))
}
func (z *fakeZFS) Set(ds, p, v string) error {
	if !z.Exists(ds) {
		return errors.New("no dataset")
	}
	z.props[ds][p] = v
	return nil
}

func elfBinary() []byte {
	b := make([]byte, 120)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = 2, 1, 1
	le := binary.LittleEndian
	le.PutUint16(b[16:], 2)
	le.PutUint16(b[18:], 62)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[52:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 1)
	le.PutUint32(b[64:], 1)
	return b
}

const mf = `{"name":"demo","version":"VER","api-version":1,"publisher":"flintwall","description":"A test addon",
"processes":[{"name":"main","binary":"bin/x86_64/demo"}],"capabilities":CAPS,
"objects":[{"path":"","kind":"singleton","title":"Demo","help":"Its settings.","fields":[{"name":"region","type":"string","help":"Where."}]}]}`

type env struct {
	t     *testing.T
	key   sign.SecretKey
	trust *pkg.Trust
	zfs   *fakeZFS
	dir   string
	now   time.Time
	// owners is what was given to whom, by path.
	owners map[string][2]int
}

func newEnv(t *testing.T) *env {
	k, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	return &env{t: t, key: k, trust: &pkg.Trust{Keys: []pkg.TrustedKey{{Key: k.Public(), Project: true}}}, zfs: newZFS(root),
		dir: filepath.Join(root, "state"), now: time.Date(2026, 11, 7, 0, 0, 0, 0, time.UTC)}
}

func (e *env) open() *Host {
	h, err := Open(e.dir, e.zfs, Datasets{Pkg: "zroot/data/addon-pkg", Data: "zroot/data/addon"}, func() time.Time { return e.now })
	if err != nil {
		e.t.Fatal(err)
	}
	h.chown = func(path string, uid, gid int) error {
		if e.owners == nil {
			e.owners = map[string][2]int{}
		}
		e.owners[path] = [2]int{uid, gid}
		return nil
	}
	return h
}

func (e *env) pkg(version, caps string) *pkg.Package {
	e.t.Helper()
	j := strings.NewReplacer("VER", version, "CAPS", caps).Replace(mf)
	m, err := manifest.Parse([]byte(j))
	if err != nil {
		e.t.Fatal(err)
	}
	b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(j), Mode: 0o644}, "bin/x86_64/demo": {Data: elfBinary(), Mode: 0o755}}, &e.key)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := pkg.Read(bytes.NewReader(b), pkg.Options{Trust: e.trust})
	if err != nil {
		e.t.Fatal(err)
	}
	return p
}

func TestInstallNeedsTheApprovalOfWhatItAsks(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	p := e.pkg("1.0.0", `{"network":{"ping":true}}`)
	pv, err := h.Install(p, "", "")
	if err != nil || !pv.NeedsApproval || len(h.Installed()) != 0 {
		t.Fatalf("a first call installed something: %v %+v", err, h.Installed())
	}
	other := e.pkg("1.0.0", `{"routes":true}`)
	if _, err := h.Install(other, pv.Hash, ""); !errors.Is(err, ErrApproval) {
		t.Fatalf("an approval for one list installed another: %v", err)
	}
	if len(e.owners) != 0 {
		t.Fatalf("a refused install gave something away: %v", e.owners)
	}
	if _, err := h.Install(p, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}
	r, ok := h.Get("demo")
	if !ok || r.UID != 3000 || r.Version != "1.0.0" {
		t.Fatalf("%+v", r)
	}
	// Its data directory is its own, so it can write there (the lab: root's 0755 wasn't).
	if o, ok := e.owners[h.DataDir("demo")]; !ok || o != [2]int{3000, 3000} {
		t.Fatalf("the data directory's owner: %v", e.owners)
	}
	delete(e.owners, h.DataDir("demo"))
	if err := h.PrepareData("demo"); err != nil || e.owners[h.DataDir("demo")] != [2]int{3000, 3000} {
		t.Fatalf("PrepareData before a start: %v %v", err, e.owners)
	}
	if err := h.PrepareData("ghost"); err == nil {
		t.Fatal("an addon that isn't installed was given a data directory")
	}
	props := e.zfs.props["zroot/data/addon/demo"]
	if props["exec"] != "off" || props["setuid"] != "off" || props["devices"] != "off" || props["quota"] != "256M" {
		t.Fatalf("data dataset: %v", props)
	}
	if err := h.Verify("demo"); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(h.PkgDir("demo", "1.0.0"), "bin", "x86_64", "demo")
	os.WriteFile(bin, append(elfBinary(), 0), 0o755)
	if err := h.Verify("demo"); err == nil {
		t.Fatal("a binary changed on disk passed the check before start")
	}
}

func TestSchemaAndUIDSurviveAReboot(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	p := e.pkg("1.0.0", `{}`)
	pv, _ := h.Install(p, "", "")
	h.Install(p, pv.Hash, "")
	h2 := e.open()
	objs, err := h2.Objects()
	if err != nil || len(objs) != 1 || objs[0].Path != "/addon/demo" {
		t.Fatalf("after reopening: %v %v", objs, err)
	}
	// The uid is never reused: uninstall, then a new addon gets the next, and demo its old one.
	if err := h2.Uninstall("demo", true, false); err != nil {
		t.Fatal(err)
	}
	pv, _ = h2.Install(p, "", "")
	h2.Install(p, pv.Hash, "")
	if r, _ := h2.Get("demo"); r.UID != 3000 {
		t.Fatalf("reinstalled with uid %d", r.UID)
	}
}

func TestUpgradeRevertAndDowngrade(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	v1 := e.pkg("1.0.0", `{"network":{"ping":true}}`)
	pv, _ := h.Install(v1, "", "")
	h.Install(v1, pv.Hash, "")
	data := h.DataDir("demo")
	os.WriteFile(filepath.Join(data, "state"), []byte("v1 data"), 0o644)

	same := e.pkg("1.1.0", `{"network":{"ping":true}}`)
	pv, err := h.Upgrade(same, "", false, "")
	if err != nil || pv.NeedsApproval {
		t.Fatalf("an upgrade asking for nothing new: %v %+v", err, pv)
	}
	r, _ := h.Get("demo")
	if r.Version != "1.1.0" || !r.Upgrading || r.Previous != "1.0.0" {
		t.Fatalf("%+v", r)
	}
	// The new version migrates its data, then fails its health check: revert.
	os.WriteFile(filepath.Join(data, "state"), []byte("v1.1 data"), 0o644)
	if err := h.Revert("demo"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(data, "state")); string(b) != "v1 data" {
		t.Fatalf("data after revert: %q", b)
	}
	if r, _ := h.Get("demo"); r.Version != "1.0.0" || r.Upgrading {
		t.Fatalf("after revert: %+v", r)
	}

	more := e.pkg("2.0.0", `{"network":{"ping":true},"routes":true}`)
	pv, err = h.Upgrade(more, "", false, "")
	if err != nil || !pv.NeedsApproval || len(pv.Added) != 1 || pv.Added[0] != "routes in tables granted to it" {
		t.Fatalf("an upgrade asking for routes: %v %+v", err, pv)
	}
	if r, _ := h.Get("demo"); r.Version != "1.0.0" {
		t.Fatal("an unapproved upgrade went in")
	}
	if _, err := h.Upgrade(more, pv.Hash, false, ""); err != nil {
		t.Fatal(err)
	}
	if err := h.Settle("demo"); err != nil {
		t.Fatal(err)
	}
	old := e.pkg("1.0.0", `{"network":{"ping":true}}`)
	if _, err := h.Upgrade(old, "", false, ""); err == nil || !strings.Contains(err.Error(), "allow-downgrade") {
		t.Fatalf("a downgrade without allow-downgrade: %v", err)
	}
	if _, err := h.Upgrade(old, "", true, ""); err != nil {
		t.Fatalf("a downgrade with allow-downgrade: %v", err)
	}
}

func TestUninstallAndPlatform(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	p := e.pkg("1.0.0", `{}`)
	pv, _ := h.Install(p, "", "")
	h.Install(p, pv.Hash, "")
	if err := h.Uninstall("demo", false, true); err == nil {
		t.Fatal("uninstalled with its config still there")
	}
	if err := h.Uninstall("demo", false, false); err != nil {
		t.Fatal(err)
	}
	if !e.zfs.Exists("zroot/data/addon/demo") {
		t.Fatal("data went without purge")
	}
	if CompareVersions("1.10.0", "1.9.9") != 1 || CompareVersions("1.0.0-rc1", "1.0.0") != -1 || CompareVersions("2.0.0", "2.0.0") != 0 {
		t.Fatal("version order")
	}
}

// Version directories do not pile up: after A to B to C only B and C are on disk, a revert
// leaves only the version returned to, and an uninstall leaves none. Expected sets are by the
// versions installed, read from the packages directory itself.
func TestOldVersionDirectoriesArePruned(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	dirs := func() string {
		ents, _ := os.ReadDir(filepath.Dir(h.PkgDir("demo", "x")))
		var n []string
		for _, d := range ents {
			n = append(n, d.Name())
		}
		return strings.Join(n, ",")
	}
	caps := `{"network":{"ping":true}}`
	v1 := e.pkg("1.0.0", caps)
	pv, _ := h.Install(v1, "", "")
	h.Install(v1, pv.Hash, "")
	if got := dirs(); got != "1.0.0" {
		t.Fatalf("after install: %q", got)
	}
	for _, v := range []string{"1.1.0", "1.2.0"} {
		if _, err := h.Upgrade(e.pkg(v, caps), "", false, ""); err != nil {
			t.Fatal(err)
		}
		h.Settle("demo")
	}
	if got := dirs(); got != "1.1.0,1.2.0" {
		t.Errorf("after 1.0.0 to 1.1.0 to 1.2.0: %q, want 1.1.0,1.2.0 (the control: both of those are kept)", got)
	}
	if _, err := h.Upgrade(e.pkg("1.3.0", caps), "", false, ""); err != nil {
		t.Fatal(err)
	}
	if err := h.Revert("demo"); err != nil {
		t.Fatal(err)
	}
	if got := dirs(); got != "1.2.0" {
		t.Errorf("after a revert: %q, want 1.2.0", got)
	}
	if err := h.Uninstall("demo", false, false); err != nil {
		t.Fatal(err)
	}
	if got := dirs(); got != "" {
		t.Errorf("after uninstall: %q", got)
	}
}

// A-2491: an installed addon's declared ports reach the registry the core's port-map check reads,
// whether or not it is enabled, and again after a reboot; one that declares none adds none.
func TestInstalledAddonsListenersReachTheRegistry(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	p := e.pkg("1.0.0", `{"network":{"listen":[{"proto":"udp","port":5351,"why":"requests"},{"proto":"udp","port":5351,"why":"again, on IPv6"},{"proto":"tcp","port":5000,"why":"control"}]}}`)
	pv, _ := h.Install(p, "", "")
	if _, err := h.Install(p, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}
	for _, hh := range []*Host{h, e.open()} {
		reg, err := schema.NewRegistry(nil)
		if err != nil {
			t.Fatal(err)
		}
		hh.DeclareListeners(reg)
		hh.DeclareListeners(reg) // declared again, as a registry rebuilt for the same addons would: no duplicates
		want := []schema.Listener{{Owner: "addon:demo", Proto: "tcp", Port: 5000}, {Owner: "addon:demo", Proto: "udp", Port: 5351}}
		if got := reg.Listeners(); !slices.Equal(got, want) {
			t.Errorf("declared %v, want %v", got, want)
		}
	}
	h2 := e.open()
	h2.Uninstall("demo", true, false)
	reg, _ := schema.NewRegistry(nil)
	h2.DeclareListeners(reg)
	if got := reg.Listeners(); len(got) != 0 {
		t.Errorf("an uninstalled addon still declares %v", got)
	}
}

// The files of an upgrade are staged where no version's directory can be, so upgrading (a
// downgrade here) to 1.0.0-a over an installed 1.0.0-a.new leaves the installed version's files in
// place, and the revert has files to return to. The control: the revert's version verifies.
func TestStagingDoesNotTouchAnotherVersionsDirectory(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	caps := `{"network":{"ping":true}}`
	v1 := e.pkg("1.0.0-a.new", caps)
	pv, _ := h.Install(v1, "", "")
	if _, err := h.Install(v1, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Upgrade(e.pkg("1.0.0-a", caps), "", true, ""); err != nil {
		t.Fatalf("the downgrade: %v", err)
	}
	if err := h.Revert("demo"); err != nil {
		t.Fatal(err)
	}
	if r, _ := h.Get("demo"); r.Version != "1.0.0-a.new" {
		t.Fatalf("after the revert: %+v", r)
	}
	if err := h.Verify("demo"); err != nil {
		t.Errorf("the reverted version's files are gone: %v", err)
	}
	ents, _ := os.ReadDir(filepath.Dir(h.PkgDir("demo", "x")))
	for _, d := range ents {
		if strings.HasPrefix(d.Name(), ".") {
			t.Errorf("a staging directory was left: %s", d.Name())
		}
	}
}

// Min-platform is held to the box's version. Above it, refused; at it, installed; and with no
// version known the package that asks for one is refused too, as nothing says the box is new enough.
func TestMinPlatformIsHeld(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	j := strings.Replace(mf, `"api-version":1,`, `"api-version":1,"min-platform":"2.0.0",`, 1)
	mk := func() *pkg.Package {
		m, err := manifest.Parse([]byte(strings.NewReplacer("VER", "1.0.0", "CAPS", "{}").Replace(j)))
		if err != nil {
			t.Fatal(err)
		}
		body := strings.NewReplacer("VER", "1.0.0", "CAPS", "{}").Replace(j)
		b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(body), Mode: 0o644}, "bin/x86_64/demo": {Data: elfBinary(), Mode: 0o755}}, &e.key)
		if err != nil {
			t.Fatal(err)
		}
		p, err := pkg.Read(bytes.NewReader(b), pkg.Options{Trust: e.trust})
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, plat := range []string{"1.9.9", ""} {
		if _, err := h.Install(mk(), "", plat); err == nil || !strings.Contains(err.Error(), "needs Flintwall 2.0.0") {
			t.Errorf("platform %q: %v", plat, err)
		}
	}
	if pv, err := h.Install(mk(), "", "2.0.0"); err != nil || !pv.NeedsApproval && len(h.Installed()) == 0 {
		t.Errorf("control, at the version: %v %+v", err, pv)
	}
}

// Cache and ha, which nothing acts on yet, are said at install; a package with neither says
// nothing of them.
func TestUnusedManifestKeysAreSaid(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	plain := e.pkg("1.0.0", `{}`)
	pv, _ := h.Install(plain, "", "")
	for _, w := range pv.Warnings {
		if strings.Contains(w, "cache") || strings.Contains(w, "(ha)") {
			t.Errorf("control: a package with neither key warns: %s", w)
		}
	}
	j := strings.Replace(strings.NewReplacer("VER", "1.0.0", "CAPS", "{}").Replace(mf), `"api-version":1,`, `"api-version":1,"cache":["tmp"],"ha":{"/addon/demo":"local"},`, 1)
	m, err := manifest.Parse([]byte(j))
	if err != nil {
		t.Fatal(err)
	}
	b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(j), Mode: 0o644}, "bin/x86_64/demo": {Data: elfBinary(), Mode: 0o755}}, &e.key)
	if err != nil {
		t.Fatal(err)
	}
	p, err := pkg.Read(bytes.NewReader(b), pkg.Options{Trust: e.trust})
	if err != nil {
		t.Fatal(err)
	}
	pv, _ = h.Install(p, "", "")
	got := strings.Join(pv.Warnings, "\n")
	if !strings.Contains(got, "cache directories") || !strings.Contains(got, "(ha)") {
		t.Errorf("warnings: %q", got)
	}
}

// pkgSigned packs and reads a version signed by key (nil: unsigned, read with allow-unsigned), against the
// trust the env holds.
func (e *env) pkgSigned(version string, key *sign.SecretKey, trust *pkg.Trust) *pkg.Package {
	e.t.Helper()
	j := strings.NewReplacer("VER", version, "CAPS", `{"network":{"ping":true}}`).Replace(mf)
	m, err := manifest.Parse([]byte(j))
	if err != nil {
		e.t.Fatal(err)
	}
	b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(j), Mode: 0o644}, "bin/x86_64/demo": {Data: elfBinary(), Mode: 0o755}}, key)
	if err != nil {
		e.t.Fatal(err)
	}
	p, err := pkg.Read(bytes.NewReader(b), pkg.Options{Trust: trust, AllowUnsigned: key == nil})
	if err != nil {
		e.t.Fatalf("reading %s: %v", version, err)
	}
	return p
}

// A signer is a key, not the eight bytes its maker chose. Two trusted keys with one id: a
// package signed by the second reads (it was "tampering" when the first was found by id alone), and an
// upgrade from the first's package to the second's is a change of signer that needs approval. The control
// is an upgrade signed by the same key, which asks for nothing.
func TestTwoKeysWithOneIDAreTwoSigners(t *testing.T) {
	e := newEnv(t)
	k2, _ := sign.Generate()
	k2.ID = e.key.ID
	trust := &pkg.Trust{Keys: []pkg.TrustedKey{{Key: k2.Public(), Project: true}, {Key: e.key.Public(), Project: true}}}
	h := e.open()
	v1 := e.pkgSigned("1.0.0", &e.key, trust)
	pv, _ := h.Install(v1, "", "")
	if _, err := h.Install(v1, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}
	if r, _ := h.Get("demo"); r.Signer.KeyHash != e.key.Public().Fingerprint() || r.Signer.KeyHash == k2.Public().Fingerprint() {
		t.Fatalf("the record names %q, not the signing key", r.Signer.KeyHash)
	}
	if pv, err := h.Upgrade(e.pkgSigned("1.1.0", &e.key, trust), "", false, ""); err != nil || pv.NeedsApproval {
		t.Fatalf("control, an upgrade signed by the same key: %v %+v", err, pv)
	}
	h.Settle("demo")
	pv, err := h.Upgrade(e.pkgSigned("1.2.0", &k2, trust), "", false, "")
	if err != nil || !pv.NeedsApproval || !strings.Contains(strings.Join(pv.Warnings, "|"), "change of signer") {
		t.Fatalf("an upgrade signed by another key with the same id: %v %+v", err, pv)
	}
}

// An unsigned upgrade over an unsigned install is a change of signer too, as nothing ties the
// two packages together: it is previewed and approved, where the same upgrade of a signed addon, by the
// same key, is not.
func TestUnsignedUpgradeOverUnsignedNeedsApproval(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	pv, _ := h.InstallWith(e.pkgSigned("1.0.0", nil, e.trust), "", "", InstallOpts{})
	if _, err := h.InstallWith(e.pkgSigned("1.0.0", nil, e.trust), pv.Hash, "", InstallOpts{}); err != nil {
		t.Fatal(err)
	}
	pv, err := h.Upgrade(e.pkgSigned("1.1.0", nil, e.trust), "", false, "")
	if err != nil || !pv.NeedsApproval {
		t.Fatalf("an unsigned upgrade over an unsigned install asked for nothing: %v %+v", err, pv)
	}
	if r, _ := h.Get("demo"); r.Version != "1.0.0" {
		t.Fatalf("it went in unapproved: %+v", r)
	}
	if _, err := h.Upgrade(e.pkgSigned("1.1.0", nil, e.trust), pv.Hash, false, ""); err != nil {
		t.Fatalf("with its approval: %v", err)
	}
}

// A revert puts back the previous version's signer with its manifest, so the record names the key of
// the code that runs and the next upgrade's change of signer compares with it. A revert of code that holds
// more than the running one, or whose signer is not the running one's, shows what it brings back and needs
// the approval an upgrade would; one that reaches the accounts needs the full group; the controls are a
// revert to code that asks for no more and has the same signer, which asks nothing.
func TestARevertIsHeldToWhatAnUpgradeIs(t *testing.T) {
	e := newEnv(t)
	k2, _ := sign.Generate()
	trust := &pkg.Trust{Keys: []pkg.TrustedKey{{Key: k2.Public(), Project: true}, {Key: e.key.Public(), Project: true}}}
	pack := func(version, caps string, key *sign.SecretKey) *pkg.Package {
		e.t.Helper()
		j := strings.NewReplacer("VER", version, "CAPS", caps).Replace(mf)
		m, err := manifest.Parse([]byte(j))
		if err != nil {
			e.t.Fatal(err)
		}
		b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(j), Mode: 0o644}, "bin/x86_64/demo": {Data: elfBinary(), Mode: 0o755}}, key)
		if err != nil {
			e.t.Fatal(err)
		}
		p, err := pkg.Read(bytes.NewReader(b), pkg.Options{Trust: trust})
		if err != nil {
			e.t.Fatal(err)
		}
		return p
	}
	install := func(h *Host, p *pkg.Package) {
		e.t.Helper()
		pv, _ := h.Install(p, "", "")
		if _, err := h.Install(p, pv.Hash, ""); err != nil {
			e.t.Fatal(err)
		}
	}
	upgrade := func(h *Host, p *pkg.Package) {
		e.t.Helper()
		pv, err := h.Upgrade(p, "", false, "")
		if err != nil {
			e.t.Fatal(err)
		}
		if pv.NeedsApproval {
			if _, err := h.Upgrade(p, pv.Hash, false, ""); err != nil {
				e.t.Fatal(err)
			}
		}
		h.Settle("demo")
	}
	ping := `{"network":{"ping":true}}`
	routes := `{"network":{"ping":true},"routes":true}`

	// The controls: same key, nothing more.
	h := e.open()
	install(h, pack("1.0.0", ping, &e.key))
	upgrade(h, pack("1.1.0", routes, &e.key))
	info, done, err := h.RevertChecked("demo", "", false)
	if err != nil || !done || info.NeedsApproval {
		t.Fatalf("control, a revert to code asking for less: %v %v %+v", err, done, info)
	}

	// More than the running code, and another signer.
	h = e.open()
	if r, _ := h.Get("demo"); r.PrevSigner != nil || r.Previous != "" {
		t.Fatalf("a revert left the previous version's record: %+v", r)
	}
	upgrade(h, pack("2.0.0", routes, &e.key))
	upgrade(h, pack("2.1.0", ping, &k2))
	r, _ := h.Get("demo")
	if r.Signer.KeyHash != k2.Public().Fingerprint() || r.PrevSigner == nil || r.PrevSigner.KeyHash != e.key.Public().Fingerprint() {
		t.Fatalf("signers before: %+v / %+v", r.Signer, r.PrevSigner)
	}
	info, done, err = h.RevertChecked("demo", "", false)
	if err != nil || done || !info.NeedsApproval || len(info.Added) != 1 || info.SignerChange == "" {
		t.Fatalf("a revert to more reach and another key asked nothing: %v %v %+v", err, done, info)
	}
	if r, _ := h.Get("demo"); r.Version != "2.1.0" {
		t.Fatalf("it reverted unapproved: %+v", r)
	}
	if _, done, err := h.RevertChecked("demo", "wrong", false); !errors.Is(err, ErrApproval) || done {
		t.Fatalf("a wrong approval: %v %v", err, done)
	}
	if _, done, err := h.RevertChecked("demo", info.Hash, false); err != nil || !done {
		t.Fatalf("with its approval: %v %v", err, done)
	}
	r, _ = h.Get("demo")
	if r.Version != "2.0.0" || r.Signer.KeyHash != e.key.Public().Fingerprint() || r.PrevSigner != nil {
		t.Fatalf("after the revert: %+v", r)
	}
	// The next upgrade's change of signer compares with the key of the code that runs.
	if pv, err := h.Upgrade(pack("2.2.0", routes, &e.key), "", false, ""); err != nil || pv.NeedsApproval {
		t.Fatalf("an upgrade by the key that runs asked for approval: %v %+v", err, pv)
	}
	h.Settle("demo")

	// The accounts: the full group alone.
	h = e.open()
	accts := `{"network":{"ping":true},"publish":["/system/user"]}`
	upgrade(h, pack("3.0.0", accts, &e.key))
	upgrade(h, pack("3.1.0", ping, &e.key))
	if info, done, err := h.RevertChecked("demo", "", false); !errors.Is(err, ErrAccounts) || done || len(info.AccountAdded) == 0 {
		t.Fatalf("a revert to code reaching the accounts without the full group: %v %v %+v", err, done, info)
	}
	if info, done, err := h.RevertChecked("demo", "", true); err != nil || done || !info.NeedsApproval {
		t.Fatalf("with the full group it is still approved: %v %v %+v", err, done, info)
	}
}

// An addon set aside because its record's manifest cannot be read keeps its data on a reinstall of
// the same name when the record still names its publisher and signing key and the package matches; a package
// of another publisher, another key, or a record that names nothing, needs replace-data as before (the
// controls). Uninstall removes a set-aside addon and leaves the data for whoever the record named.
func TestASetAsideAddonsDataIsKeptForItsOwn(t *testing.T) {
	setup := func(t *testing.T, damage func(map[string]any)) (*env, *Host) {
		e := newEnv(t)
		h := e.open()
		p := e.pkg("1.0.0", `{"network":{"ping":true}}`)
		pv, _ := h.Install(p, "", "")
		if _, err := h.Install(p, pv.Hash, ""); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(h.DataDir("demo"), "state"), []byte("kept"), 0o644)
		f := filepath.Join(e.dir, "demo.json")
		b, _ := os.ReadFile(f)
		var rec map[string]any
		json.Unmarshal(b, &rec)
		rec["manifest"] = map[string]any{"name": 42}
		damage(rec)
		b, _ = json.Marshal(rec)
		os.WriteFile(f, b, 0o600)
		h = e.open()
		if !h.IsSetAside("demo") {
			t.Fatal("not set aside")
		}
		return e, h
	}
	reinstall := func(e *env, h *Host, p *pkg.Package, o InstallOpts) error {
		pv, err := h.InstallWith(p, "", "", o)
		if err != nil {
			return err
		}
		_, err = h.InstallWith(p, pv.Hash, "", o)
		return err
	}
	kept := func(h *Host) bool {
		b, err := os.ReadFile(filepath.Join(h.DataDir("demo"), "state"))
		return err == nil && string(b) == "kept"
	}

	e, h := setup(t, func(map[string]any) {})
	if err := reinstall(e, h, e.pkg("1.0.0", `{"network":{"ping":true}}`), InstallOpts{}); err != nil || !kept(h) || h.IsSetAside("demo") {
		t.Fatalf("the same publisher and key: %v, kept %v", err, kept(h))
	}

	// A record of another publisher, one with no signer, and one whose key is not the package's.
	for name, damage := range map[string]func(map[string]any){
		"another publisher": func(r map[string]any) { r["publisher"] = "someone-else" },
		"no signer":         func(r map[string]any) { delete(r, "signer") },
		"no publisher":      func(r map[string]any) { delete(r, "publisher") },
	} {
		e, h := setup(t, damage)
		if err := reinstall(e, h, e.pkg("1.0.0", `{"network":{"ping":true}}`), InstallOpts{}); !errors.Is(err, ErrReplaceData) || !kept(h) {
			t.Fatalf("%s: %v, kept %v", name, err, kept(h))
		}
		if err := reinstall(e, h, e.pkg("1.0.0", `{"network":{"ping":true}}`), InstallOpts{ReplaceData: true}); err != nil || kept(h) {
			t.Fatalf("%s, replace-data: %v, kept %v", name, err, kept(h))
		}
	}
	e, h = setup(t, func(r map[string]any) {
		s := r["signer"].(map[string]any)
		s["KeyHash"], s["KeyID"] = "0000", "0000"
	})
	if err := reinstall(e, h, e.pkg("1.0.0", `{"network":{"ping":true}}`), InstallOpts{}); !errors.Is(err, ErrKeyChanged) || !kept(h) {
		t.Fatalf("another key: %v, kept %v", err, kept(h))
	}

	// Uninstall of a set-aside addon.
	e, h = setup(t, func(map[string]any) {})
	if err := h.Uninstall("demo", false, true); err == nil {
		t.Fatal("uninstalled with config")
	}
	if err := h.Uninstall("demo", false, false); err != nil {
		t.Fatalf("uninstall of a set-aside addon: %v", err)
	}
	if h.IsSetAside("demo") || len(h.Unreadable()) != 0 {
		t.Fatalf("still set aside: %v", h.Unreadable())
	}
	if _, err := os.Stat(filepath.Join(e.dir, "demo.json")); !os.IsNotExist(err) {
		t.Fatalf("the damaged record is still there: %v", err)
	}
	if !kept(h) {
		t.Fatal("uninstall without purge lost the data")
	}
	if err := reinstall(e, e.open(), e.pkg("1.0.0", `{"network":{"ping":true}}`), InstallOpts{}); err != nil {
		t.Fatalf("an install after the uninstall: %v", err)
	}
	e, h = setup(t, func(map[string]any) {})
	if err := h.Uninstall("demo", true, false); err != nil || kept(h) {
		t.Fatalf("purge: %v, kept %v", err, kept(h))
	}
	if err := h.Uninstall("nothere", false, false); err == nil {
		t.Fatal("uninstalled an addon that is not there")
	}
}

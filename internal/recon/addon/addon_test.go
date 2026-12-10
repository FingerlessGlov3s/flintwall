package addon_test

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/addon/sandbox"
	"flintwall.org/flintwall/internal/addon/supervisor"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/addon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/testenv"
	"flintwall.org/flintwall/internal/update/sign"
)

type F = map[string]any

var bg = context.Background()

// zfs keeps datasets as directories, which is all the host asks of it here.
type zfs struct{ root string }

func (z zfs) Mountpoint(ds string) string { return filepath.Join(z.root, filepath.FromSlash(ds)) }
func (z zfs) Exists(ds string) bool {
	_, err := os.Stat(z.Mountpoint(ds))
	return err == nil
}
func (z zfs) Create(ds string, _ map[string]string) error {
	return os.MkdirAll(z.Mountpoint(ds), 0o755)
}
func (z zfs) Snapshot(string, string) error        { return nil }
func (z zfs) HasSnapshot(string, string) bool      { return false }
func (z zfs) Rollback(string, string) error        { return nil }
func (z zfs) DestroySnapshot(string, string) error { return nil }
func (z zfs) Destroy(ds string) error              { return os.RemoveAll(z.Mountpoint(ds)) }
func (z zfs) Set(string, string, string) error     { return nil }

// runner records what it was told.
type runner struct {
	mu    sync.Mutex
	run   map[string]addon.Want
	calls []string
	rows  map[string]map[string]any
}

func (r *runner) Run(_ context.Context, name string, w addon.Want) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.run[name] = w
	r.calls = append(r.calls, "run "+name)
	return nil
}
func (r *runner) Stop(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.run, name)
	r.calls = append(r.calls, "stop "+name)
	return nil
}
func (r *runner) ReportedRow(name, path, id string) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rows[name+" "+path+" "+id]
}
func (r *runner) Restart(_ context.Context, name string) error {
	r.calls = append(r.calls, "restart "+name)
	return nil
}
func (r *runner) Running() map[string]addon.Want {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]addon.Want{}
	for k, v := range r.run {
		out[k] = v
	}
	return out
}
func (r *runner) Status(name string) addon.RunStatus {
	if _, ok := r.Running()[name]; ok {
		return addon.RunStatus{State: supervisor.Running}
	}
	return addon.RunStatus{}
}
func (r *runner) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	c := r.calls
	r.calls = nil
	return c
}

func elf() []byte {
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

const demo = `{"name":"demo","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"A test addon",
"processes":[{"name":"main","binary":"bin/x86_64/demo"}],"capabilities":{"network":{"ping":true}},"resources":{"memory-max":"32M"}}`

type env struct {
	b         *testbox.Box
	a         commit.Actor
	r         *runner
	changed   int
	uploadDir string
}

func setup(t *testing.T) *env {
	t.Helper()
	root := t.TempDir()
	k, _ := sign.Generate()
	m, err := manifest.Parse([]byte(demo))
	if err != nil {
		t.Fatal(err)
	}
	b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(demo), Mode: 0o644}, "bin/x86_64/demo": {Data: elf(), Mode: 0o755}}, &k)
	if err != nil {
		t.Fatal(err)
	}
	up := filepath.Join(root, "upload")
	os.MkdirAll(up, 0o755)
	os.WriteFile(filepath.Join(up, "demo.fwa"), b, 0o644)
	h, err := host.Open(filepath.Join(root, "state"), zfs{root}, host.Datasets{Pkg: "pkg", Data: "data"}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	h.SetChown(testenv.Lchown)
	e := &env{r: &runner{run: map[string]addon.Want{}}, uploadDir: up}
	var box *testbox.Box
	sub := addon.New(addon.Options{Host: h, Runner: e.r, ProjectKeys: []pkg.TrustedKey{{Key: k.Public(), Project: true}}, UploadDir: up,
		ClearOwner: func(ctx context.Context, owner string) error {
			_, err := box.Engine.ManagedClearOwner(ctx, commit.System, owner)
			return err
		},
		OwnerRecords:  func(owner string) []string { return box.Engine.ManagedOwnerRecords(owner) },
		SchemaChanged: func() { e.changed++ }})
	box = testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&system.Addon, &system.AddonSettings}, Subsystems: []recon.Subsystem{sub}})
	e.b, e.a = box, box.Session("alice")
	return e
}

func (e *env) action(t *testing.T, sel, name string, args F) (map[string]any, error) {
	t.Helper()
	return e.b.Engine.RunAction(bg, e.a, system.AddonPath, sel, name, args)
}

func TestInstallRunStopUninstall(t *testing.T) {
	e := setup(t)
	out, err := e.action(t, "", "install", F{"file": "demo.fwa"})
	if err != nil || out["installed"] != false || e.changed != 0 {
		t.Fatalf("a first install call: %v %v", out, err)
	}
	hash, _ := out["approval-hash"].(string)
	if _, err := e.action(t, "", "install", F{"file": "demo.fwa", "approve": strings.Repeat("0", 64)}); err == nil {
		t.Fatal("installed with the wrong approval")
	}
	if out, err := e.action(t, "", "install", F{"file": "demo.fwa", "approve": hash}); err != nil || out["installed"] != true || e.changed != 1 {
		t.Fatalf("install: %v %v", out, err)
	}

	c := e.b.Candidate(e.a)
	e.b.Add(e.a, c, system.AddonPath, F{"name": "ghost", "disabled": false})
	if rep, err := e.b.Engine.Commit(bg, commit.Request{Actor: e.a, Candidate: c, Message: "test"}); err == nil && rep.Status == commit.StatusApplied {
		t.Fatal("a row for an addon that isn't installed committed (A-665)")
	}
	e.b.Engine.Discard(e.a, c)

	c = e.b.Candidate(e.a)
	id := e.b.Add(e.a, c, system.AddonPath, F{"name": "demo"})
	e.b.MustApply(e.a, c)
	if len(e.r.take()) != 0 {
		t.Fatal("an addon started while disabled, its default")
	}
	c = e.b.Candidate(e.a)
	e.b.Set(e.a, c, system.AddonPath, id, F{"disabled": false})
	e.b.MustApply(e.a, c)
	w, ok := e.r.Running()["demo"]
	if !ok || w.Limits.MemoryMax != 32<<20 || w.Limits.PidsMax != 64 || w.Timers.StartTimeout != 30*time.Second {
		t.Fatalf("running %v: %+v", ok, w)
	}
	e.r.take()

	c = e.b.Candidate(e.a)
	e.b.Set(e.a, c, system.AddonPath, id, F{"start-timeout": "45s"})
	e.b.MustApply(e.a, c)
	if got := e.r.take(); len(got) != 1 || got[0] != "run demo" || e.r.Running()["demo"].Timers.StartTimeout != 45*time.Second {
		t.Fatalf("a timer change: %v", got)
	}
	c = e.b.Candidate(e.a)
	e.b.Set(e.a, c, system.AddonPath, id, F{"memory-max": "128M"})
	e.b.MustApply(e.a, c)
	if got := e.r.take(); len(got) != 2 || got[0] != "stop demo" || got[1] != "run demo" {
		t.Fatalf("a limit change restarts it: %v", got)
	}

	st, err := e.b.Engine.RowStatus(bg, e.a, system.AddonPath, id)
	if err != nil || st["state"] != "running" || st["version"] != "1.0.0" || !strings.Contains(st["capabilities"].(string), "ping") {
		t.Fatalf("status: %v %v", st, err)
	}

	if _, err := e.action(t, "", "uninstall", F{"name": "demo"}); err == nil {
		t.Fatal("uninstalled with its row still there")
	}
	c = e.b.Candidate(e.a)
	if _, err := e.b.Engine.Remove(e.a, c, system.AddonPath, id); err != nil {
		t.Fatal(err)
	}
	e.b.MustApply(e.a, c)
	if _, ok := e.r.Running()["demo"]; ok {
		t.Fatal("still running after its row went")
	}
	if out, err := e.action(t, "", "uninstall", F{"name": "demo"}); err != nil || out["uninstalled"] != "demo" {
		t.Fatalf("uninstall: %v %v", out, err)
	}
}

// A-138: installing is the addon permission's, beside commit.
func TestInstallNeedsTheAddonPermission(t *testing.T) {
	e := setup(t)
	bob := commit.Actor{User: "bob", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true}}
	if _, err := e.b.Engine.RunAction(bg, bob, system.AddonPath, "", "install", F{"file": "demo.fwa"}); err == nil {
		t.Fatal("installed without the addon permission")
	}
	if _, err := e.action(t, "", "install", F{"file": "demo.fwa"}); err != nil {
		t.Fatalf("the control, with it: %v", err)
	}
}

// signer-state reads the running config's trusted keys: an addon signed by an operator's key,
// still trusted, is trusted. The lab's probe showed key-removed with its key in trusted-keys, as
// status read the image's keys alone. The control: with the key taken out, key-removed.
func TestSignerStateReadsTheOperatorsKeys(t *testing.T) {
	e := setup(t)
	k2, _ := sign.Generate()
	lab := strings.Replace(demo, `"publisher":"flintwall"`, `"publisher":"lab"`, 1)
	m, err := manifest.Parse([]byte(lab))
	if err != nil {
		t.Fatal(err)
	}
	b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(lab), Mode: 0o644}, "bin/x86_64/demo": {Data: elf(), Mode: 0o755}}, &k2)
	if err != nil {
		t.Fatal(err)
	}
	dir := e.uploadDir
	if err := os.WriteFile(filepath.Join(dir, "lab.fwa"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	trust := func(keys []any) {
		c := e.b.Candidate(e.a)
		e.b.Set(e.a, c, system.AddonSettingsPath, "", F{"trusted-keys": keys})
		e.b.MustApply(e.a, c)
	}
	trust([]any{"lab:" + k2.Public().String()})
	out, err := e.action(t, "", "install", F{"file": "lab.fwa"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.action(t, "", "install", F{"file": "lab.fwa", "approve": out["approval-hash"]}); err != nil {
		t.Fatal(err)
	}
	c := e.b.Candidate(e.a)
	id := e.b.Add(e.a, c, system.AddonPath, F{"name": "demo"})
	e.b.MustApply(e.a, c)
	if st, err := e.b.Engine.RowStatus(bg, e.a, system.AddonPath, id); err != nil || st["signer-state"] != "trusted" {
		t.Fatalf("with its key trusted: %v %v", st["signer-state"], err)
	}
	trust([]any{})
	if st, err := e.b.Engine.RowStatus(bg, e.a, system.AddonPath, id); err != nil || st["signer-state"] != "key-removed" {
		t.Fatalf("with its key taken out: %v %v", st["signer-state"], err)
	}
}

// Plan is pure (a dry run calls it too), so what Apply starts is what its own Plan was
// given. A second Plan for another candidate (different limits, a different addon) between a
// commit's Plan and its Apply must not change what that Apply runs. The control: an Apply of the
// second plan runs the second candidate's values.
func TestApplyRunsItsOwnPlan(t *testing.T) {
	r := &runner{run: map[string]addon.Want{}}
	s := addon.New(addon.Options{Runner: r})
	real := addon.State{"demo": {Version: "1.0.0", Limits: sandbox.Limits{MemoryMax: 32 << 20}}}
	dry := addon.State{"demo": {Version: "2.0.0", Limits: sandbox.Limits{MemoryMax: 512 << 20}}, "other": {Version: "1.0.0"}}
	realOps := s.Plan(real, addon.State{})
	dryOps := s.Plan(dry, addon.State{})
	if err := s.Apply(bg, realOps); err != nil {
		t.Fatal(err)
	}
	got := r.Running()
	if len(got) != 1 || got["demo"].Version != "1.0.0" || got["demo"].Limits.MemoryMax != 32<<20 {
		t.Fatalf("the commit's Apply ran %+v after a dry run's Plan", got)
	}
	r2 := &runner{run: map[string]addon.Want{}}
	s2 := addon.New(addon.Options{Runner: r2})
	s2.Plan(real, addon.State{})
	dryOps = s2.Plan(dry, addon.State{})
	if err := s2.Apply(bg, dryOps); err != nil {
		t.Fatal(err)
	}
	if got := r2.Running(); len(got) != 2 || got["demo"].Version != "2.0.0" {
		t.Fatalf("control: the dry plan's Apply ran %+v", got)
	}
}

// A package whose list reaches the box's accounts is for root or a user in the full group to look at
// the approval for, let alone give it: bob has the addon permission and commit, and is refused at the
// first call (no preview, nothing installed) and with an approval hash alice gave; alice, in full, is
// shown the approval and installs it. The control for bob: a package that asks for nothing like it.
func TestAccountPackageNeedsTheFullGroup(t *testing.T) {
	e := setup(t)
	k, _ := sign.Generate()
	tc := e.b.Candidate(e.a)
	e.b.Set(e.a, tc, system.AddonSettingsPath, "", F{"trusted-keys": []any{"lab:" + k.Public().String()}})
	e.b.MustApply(e.a, tc)
	acct := strings.NewReplacer(`"name":"demo"`, `"name":"keysmith"`, `"publisher":"flintwall"`, `"publisher":"lab"`, `"network":{"ping":true}`, `"publish":["/system/user"]`).Replace(demo)
	m, err := manifest.Parse([]byte(acct))
	if err != nil {
		t.Fatal(err)
	}
	b, err := pkg.Pack(m, map[string]pkg.File{"manifest.json": {Data: []byte(acct), Mode: 0o644}, "bin/x86_64/demo": {Data: elf(), Mode: 0o755}}, &k)
	if err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(e.uploadDir, "keysmith.fwa"), b, 0o644)
	bob := commit.Actor{User: "bob", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermCommit: true, commit.PermAddon: true}}
	if _, err := e.b.Engine.RunAction(bg, bob, system.AddonPath, "", "install", F{"file": "keysmith.fwa"}); err == nil || !strings.Contains(err.Error(), "full group") {
		t.Fatalf("bob was shown the approval for a package that reaches the accounts: %v", err)
	}
	out, err := e.action(t, "", "install", F{"file": "keysmith.fwa"})
	hash, _ := out["approval-hash"].(string)
	if err != nil || hash == "" || out["installed"] != false {
		t.Fatalf("alice's first call: %v %v", out, err)
	}
	if out, err := e.b.Engine.RunAction(bg, bob, system.AddonPath, "", "install", F{"file": "keysmith.fwa", "approve": hash}); err == nil || out["installed"] == true {
		t.Fatalf("bob approved it with alice's hash: %v %v", out, err)
	}
	if out, err := e.action(t, "", "install", F{"file": "keysmith.fwa", "approve": hash}); err != nil || out["installed"] != true {
		t.Fatalf("alice's approval: %v %v", out, err)
	}
	if _, err := e.b.Engine.RunAction(bg, bob, system.AddonPath, "", "install", F{"file": "demo.fwa"}); err != nil {
		t.Fatalf("control, bob and a package with no such reach: %v", err)
	}
}

package container

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/container/component"
	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// instOS is the fake with an installer: a bundle's file name is the version it holds, and a
// version in failStart never gets its manager running.
type instOS struct {
	*fakeOS
	preferred string
	removed   []string
	failStart string
	// uninstalled records each Uninstall: whether it purged, and which dataset it was told.
	uninstalled []string
}

func (o *instOS) Install(file string, v component.Verifier, core string) (component.Index, error) {
	if v == nil {
		return component.Index{}, errors.New("no verifier")
	}
	for _, ix := range o.installed {
		if ix.Version == file {
			return ix, errors.New("installed already")
		}
	}
	ix := component.Index{Version: file, MinCore: "1.0.0", MaxCore: "1.9.0"}
	o.installed = append(o.installed, ix)
	return ix, nil
}
func (o *instOS) Uninstall(purge bool, pool string) error {
	o.uninstalled = append(o.uninstalled, fmt.Sprintf("purge=%v pool=%s", purge, pool))
	return nil
}
func (o *instOS) RemoveVersion(v string) error {
	if o.mounted == v {
		return errors.New("mounted")
	}
	o.installed = slices.DeleteFunc(o.installed, func(ix component.Index) bool { return ix.Version == v })
	o.removed = append(o.removed, v)
	return nil
}
func (o *instOS) Preferred() string           { return o.preferred }
func (o *instOS) SetPreferred(v string) error { o.preferred = v; return nil }
func (o *instOS) StartManager(v, p string) error {
	if v == o.failStart {
		o.log = append(o.log, "start-failed "+v)
		return errors.New("crun won't run")
	}
	return o.fakeOS.StartManager(v, p)
}

// running sets up a component 1.0.0 with web running on it, and an action env whose reconcile is
// a pass over e.
func running(t *testing.T) (*Subsystem, *instOS, *fakeMgr, *recon.ActionEnv, *schema.Effective) {
	s, f, m := setup()
	o := &instOS{fakeOS: f}
	s.o.OS = o
	now := time.Unix(0, 0)
	s.clock = func() time.Time { return now }
	s.sleep = func(d time.Duration) { now = now.Add(d) }
	e := eff(t, true, web())
	pass(t, s, e)
	m.statuses = []ctl.Status{{ID: "01J00000000000000000000C00", State: "running"}}
	m.stopOnEmpty = true
	env := &recon.ActionEnv{Reconcile: func(context.Context, string) error {
		d, err := s.Desired(e)
		if err != nil {
			return err
		}
		a, _ := s.Actual(context.Background())
		return s.Apply(context.Background(), s.Plan(d, a))
	}}
	return s, o, m, env, e
}

func settingsRow(e *schema.Effective) *schema.EffRow {
	r, _ := e.Row(ct.SettingsPath, schema.SingletonID)
	return &r
}

// update: the containers stop, the manager goes, the new version is mounted and the manager starts
// from it, in that order, and the old is kept.
func TestComponentUpdateMovesEverythingOver(t *testing.T) {
	s, o, m, env, e := running(t)
	o.log, m.reqs = nil, nil
	out, err := s.updateComponent(context.Background(), env, o, settingsRow(e), "1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if o.mounted != "1.1.0" || !o.running || out["previous-version"] != "1.0.0" {
		t.Fatalf("mounted %s running %v: %v", o.mounted, o.running, out)
	}
	if got := strings.Join(o.log, ","); got != "stop,unmount,mount 1.1.0,start 1.1.0" {
		t.Errorf("order: %s", got)
	}
	if r := strings.Join(m.reqs, " "); !strings.HasPrefix(r, "status0 hold0 status0 secrets0 apply1") {
		t.Errorf("the containers weren't stopped first: %s", r)
	}
	if len(o.installed) != 2 || len(o.removed) != 0 {
		t.Errorf("component-keep 1 should keep 1.0.0: %v removed %v", o.installed, o.removed)
	}
	// A further update prunes beyond component-keep, oldest first.
	if _, err := s.updateComponent(context.Background(), env, o, settingsRow(e), "1.2.0"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(o.removed, []string{"1.0.0"}) {
		t.Errorf("removed %v", o.removed)
	}
}

func TestComponentUpdateRefusesAnOlderVersion(t *testing.T) {
	s, o, _, env, e := running(t)
	if _, err := s.updateComponent(context.Background(), env, o, settingsRow(e), "0.9.0"); err == nil {
		t.Fatal("an older version was taken as an update")
	}
	if o.mounted != "1.0.0" || len(o.installed) != 1 || o.preferred != "" {
		t.Errorf("the refused version stayed: %v %v %q", o.mounted, o.installed, o.preferred)
	}
}

// A version whose manager never starts is removed, and the old one runs again.
func TestFailedComponentUpdateKeepsTheOld(t *testing.T) {
	s, o, _, env, e := running(t)
	o.failStart = "1.1.0"
	_, err := s.updateComponent(context.Background(), env, o, settingsRow(e), "1.1.0")
	if err == nil {
		t.Fatal("a failed update said it worked")
	}
	if o.mounted != "1.0.0" || !o.running || o.preferred != "1.0.0" {
		t.Errorf("the old version isn't back: mounted %s running %v preferred %s", o.mounted, o.running, o.preferred)
	}
	if !slices.Equal(o.removed, []string{"1.1.0"}) {
		t.Errorf("removed %v", o.removed)
	}
}

func TestComponentRollbackReturnsToTheKeptVersion(t *testing.T) {
	s, o, _, env, e := running(t)
	if _, err := s.rollbackComponent(context.Background(), env, o); err == nil {
		t.Error("a rollback with nothing kept said it worked")
	}
	if _, err := s.updateComponent(context.Background(), env, o, settingsRow(e), "1.1.0"); err != nil {
		t.Fatal(err)
	}
	out, err := s.rollbackComponent(context.Background(), env, o)
	if err != nil {
		t.Fatal(err)
	}
	if o.mounted != "1.0.0" || !o.running || out["component-version"] != "1.0.0" {
		t.Errorf("mounted %s running %v: %v", o.mounted, o.running, out)
	}
	// The choice holds: a pass doesn't move back to the newest.
	pass(t, s, e)
	if o.mounted != "1.0.0" {
		t.Errorf("a pass moved to %s", o.mounted)
	}
	st, _ := s.Status(context.Background(), *settingsRow(e))
	if st["component-version"] != "1.0.0" || !slices.Equal(st["component-kept"].([]string), []string{"1.1.0"}) {
		t.Errorf("status %v", st)
	}
}

// Install is for the first version only: a second goes through update, which moves containers.
func TestInstallRefusesWhenInstalled(t *testing.T) {
	s, o, _, _, e := running(t)
	if _, err := s.Action(context.Background(), ct.SettingsPath, "install", settingsRow(e), "", map[string]any{"file": "1.1.0"}); err == nil {
		t.Error("install took a second version")
	}
	if len(o.installed) != 1 {
		t.Errorf("%v", o.installed)
	}
}

// install, update and load take a file's name in the upload directory, never a path: the core runs
// as root, and a path would let anyone allowed the action make it read any file on the box. The
// control: a plain name is opened in the upload directory.
func TestUploadedFilesAreNamesInTheUploadDir(t *testing.T) {
	s, f, _ := setup()
	f.installed = nil
	o := &instOS{fakeOS: f}
	s.o.OS = o
	up := filepath.Join("var", "upload", "container")
	s.o.UploadDir = up
	e := eff(t, false)
	for _, bad := range []any{"/etc/shadow", "../../etc/shadow", "sub/b.fwc", `sub\b.fwc`, ".hidden", "", nil} {
		if _, err := s.Action(context.Background(), ct.SettingsPath, "install", settingsRow(e), "", map[string]any{"file": bad}); err == nil {
			t.Errorf("install took %v", bad)
		}
	}
	if len(o.installed) != 0 {
		t.Fatalf("a refused name reached the installer: %v", o.installed)
	}
	if _, err := s.Action(context.Background(), ct.SettingsPath, "install", settingsRow(e), "", map[string]any{"file": "b.fwc"}); err != nil {
		t.Fatal(err)
	}
	if len(o.installed) != 1 || o.installed[0].Version != filepath.Join(up, "b.fwc") {
		t.Errorf("control: installed %v", o.installed)
	}
	s.o.UploadDir = ""
	if _, err := s.uploaded("b.fwc"); err == nil {
		t.Error("a name with no upload directory")
	}
}

// Found on the lab: an install left an enabled container stopped, with E-CT-1 up, until the next
// periodic pass. It runs a pass at once now. The control: a refused install runs none.
func TestInstallReconcilesAtOnce(t *testing.T) {
	s, f, _ := setup()
	f.installed = nil
	o := &instOS{fakeOS: f}
	s.o.OS = o
	s.o.UploadDir = t.TempDir()
	e := eff(t, true, web())
	passes := 0
	ctx := recon.WithActionEnv(context.Background(), &recon.ActionEnv{Reconcile: func(context.Context, string) error { passes++; return nil }})
	if _, err := s.Action(ctx, ct.SettingsPath, "install", settingsRow(e), "", map[string]any{"file": "../x"}); err == nil || passes != 0 {
		t.Fatalf("control: a refused install: %v, %d passes", err, passes)
	}
	if _, err := s.Action(ctx, ct.SettingsPath, "install", settingsRow(e), "", map[string]any{"file": "b.fwc"}); err != nil {
		t.Fatal(err)
	}
	if passes != 1 {
		t.Errorf("%d passes after an install", passes)
	}
}

// busyOS is the installer whose old mount is busy for the first few tries, as shims still ending
// keep it on a box.
type busyOS struct {
	*instOS
	busy int
}

func (o *busyOS) Mount(v string) error {
	if o.busy > 0 {
		o.busy--
		return errors.New("device or resource busy")
	}
	return o.instOS.Mount(v)
}

// Found on the lab: the update's first pass met the old version's mount still busy, and the whole
// update was given up, 0.13.0 kept. Passes are tried again until the deadline. The control is
// TestFailedComponentUpdateKeepsTheOld, whose manager never starts: still given up.
func TestComponentUpdateWaitsOutABusyMount(t *testing.T) {
	s, o, _, env, e := running(t)
	b := &busyOS{instOS: o, busy: 2}
	s.o.OS = b
	if _, err := s.updateComponent(context.Background(), env, b, settingsRow(e), "1.1.0"); err != nil {
		t.Fatalf("a busy mount for two passes: %v", err)
	}
	if o.mounted != "1.1.0" || !o.running {
		t.Errorf("mounted %s running %v", o.mounted, o.running)
	}
}

// passAsTheEngine applies a pass's ops as the engine's graph does: everything that isn't a Remove
// first, then the Removes.
func passAsTheEngine(t *testing.T, s *Subsystem, e *schema.Effective) {
	t.Helper()
	d, err := s.Desired(e)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := s.Actual(context.Background())
	var fwd, rev []recon.Op
	for _, o := range s.Plan(d, a) {
		if o.Remove {
			rev = append(rev, o)
		} else {
			fwd = append(fwd, o)
		}
	}
	if err := s.Apply(context.Background(), fwd); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(context.Background(), rev); err != nil {
		t.Fatal(err)
	}
}

// Found on the lab: the switch's stop-manager was a Remove, which the engine runs after every other
// op, so the new version's mount came while the old manager still ran from the old one, and every
// update failed at "busy". Applied in the engine's order, the manager stops before the mount. The
// control: the same with nothing to switch stops nothing.
func TestComponentSwitchStopsTheManagerBeforeMounting(t *testing.T) {
	s, o, m, _, e := running(t)
	passAsTheEngine(t, s, e)
	if strings.Contains(strings.Join(o.log, ","), "stop") {
		t.Fatalf("control: a pass with nothing to switch stopped the manager: %v", o.log)
	}
	o.installed = append(o.installed, component.Index{Version: "1.1.0", MinCore: "1.0.0", MaxCore: "1.9.0"})
	o.preferred = "1.1.0"
	m.statuses = []ctl.Status{{ID: "01J00000000000000000000C00", State: "stopped"}}
	o.log = nil
	passAsTheEngine(t, s, e)
	got := strings.Join(o.log, ",")
	if !strings.HasPrefix(got, "stop,unmount,mount 1.1.0") {
		t.Errorf("order: %s", got)
	}
}

// The manager's pull queue shows in the settings status (A-824). The control is the idle manager,
// which reads zero for both, so a status that always said "queued" would fail.
func TestStatusShowsQueuedPulls(t *testing.T) {
	s, o, m := setup()
	e := eff(t, true, web())
	pass(t, s, e)
	_ = o
	st, _ := s.Status(context.Background(), *settingsRow(e))
	if st["image-pulls-running"] != 0 || st["image-pulls-queued"] != 0 {
		t.Fatalf("idle: %v", st)
	}
	m.pulls = [2]int{2, 3}
	st, _ = s.Status(context.Background(), *settingsRow(e))
	if st["image-pulls-running"] != 2 || st["image-pulls-queued"] != 3 {
		t.Fatalf("busy: %v", st)
	}
}

// A bundle or a layout is uploaded through the API into the upload directory (A-1881): a file not of
// its kind is refused on its first chunk. The control: a tar is taken as a layout, and listed.
func TestUploadIntoTheUploadDir(t *testing.T) {
	s, _, _ := setup()
	up := t.TempDir()
	s.o.UploadDir = up
	s.uploads.Path = up
	e := eff(t, false)
	b64 := func(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
	junk := bytes.Repeat([]byte("j"), 600)
	if _, err := s.Action(context.Background(), ct.SettingsPath, "upload", settingsRow(e), "", map[string]any{"file": "b.fwc", "data": b64(junk), "done": true}); err == nil || !isArgCode(err, "E-CT-77") {
		t.Fatalf("junk as a bundle: %v", err)
	}
	var lay bytes.Buffer
	w := tar.NewWriter(&lay)
	w.WriteHeader(&tar.Header{Name: "oci-layout", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
	w.Write([]byte("{}"))
	w.Close()
	out, err := s.Action(context.Background(), ct.SettingsPath, "upload", settingsRow(e), "", map[string]any{"file": "img.tar", "data": b64(lay.Bytes()), "done": true})
	if err != nil || out["uploaded"] != true {
		t.Fatalf("a layout: %v %v", out, err)
	}
	if _, err := os.Stat(filepath.Join(up, "img.tar")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Action(context.Background(), ct.SettingsPath, "remove-upload", settingsRow(e), "", map[string]any{"file": "img.tar"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Action(context.Background(), ct.SettingsPath, "upload", settingsRow(e), "", map[string]any{"file": "img.exe", "data": b64(lay.Bytes())}); err == nil {
		t.Fatal("a name of no kind is taken")
	}
}

// uninstall purge-data destroys the dataset pool-dataset names, whatever the manager last ran with
// And says which. Controls: with the default pool-dataset the core's own dataset is
// named, and without purge-data nothing is destroyed.
func TestUninstallPurgesTheConfiguredPool(t *testing.T) {
	for _, tc := range []struct {
		settings map[string]any
		purge    bool
		want     string
	}{
		{map[string]any{"pool-dataset": "tank/ct"}, true, "purge=true pool=tank/ct"},
		{nil, true, "purge=true pool=zroot/data/container"},
		{map[string]any{"pool-dataset": "tank/ct"}, false, "purge=false pool=tank/ct"},
	} {
		s, f, _ := setup()
		o := &instOS{fakeOS: f}
		s.o.OS = o
		e := effWith(t, false, tc.settings)
		out, err := s.Action(context.Background(), ct.SettingsPath, "uninstall", settingsRow(e), "", map[string]any{"purge-data": tc.purge})
		if err != nil || len(o.uninstalled) != 1 || o.uninstalled[0] != tc.want {
			t.Fatalf("%v: %v, uninstalled %v", tc.settings, err, o.uninstalled)
		}
		if got := out["destroyed-datasets"]; tc.purge && got == nil || !tc.purge && got != nil {
			t.Errorf("%v purge=%v: result %v", tc.settings, tc.purge, out)
		}
	}
}

func isArgCode(err error, code string) bool {
	var ae *recon.ArgError
	if errors.As(err, &ae) {
		return ae.Code == code
	}
	var ce *commit.Error
	return errors.As(err, &ce) && ce.Kind == commit.ErrInvalid && ce.Problems[0].Code == code && ce.Problems[0].Field != ""
}

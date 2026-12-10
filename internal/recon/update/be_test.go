package update

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/update/bootenv"
	"flintwall.org/flintwall/internal/update/box"
)

type beEnv struct {
	*env
	s     *sim
	mu    sync.Mutex
	calls [][]string
	fail  string
	// keep records the keep-auth calls, in order, with what fw-update had been asked by then;
	// noKeep leaves the environment without keep-auth; commits overrides the commits since.
	keep    []string
	noKeep  bool
	commits []recon.CommitInfo
	// runAction, when set, is what the engine answers an action with (a failing backup push).
	runAction func(ctx context.Context, path, selector, name string, args map[string]any) (map[string]any, error)
}

func newBEEnv(t *testing.T) *beEnv {
	e, s := installEnv(t)
	s.envs = []bootenv.BE{
		{Name: "fw-1.0.0", Version: "1.0.0", Running: true, Default: true, State: "committed", ConfigRevision: 10, HasConfig: true},
		{Name: "fw-0.9.0", Version: "0.9.0", Schema: schema.Version, State: "committed", ConfigRevision: 4, HasConfig: true, Note: "the old one"},
		{Name: "fw-0.8.0", Version: "0.8.0", State: "failed", Reason: "the core did not answer", ConfigRevision: 2, HasConfig: true},
	}
	b := &beEnv{env: e, s: s}
	inner := e.fw.ext
	e.fw.ext = func(ctx context.Context, a []string) ([]byte, []byte, error, bool) {
		if a[0] == "be" || a[0] == "verify-be" {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.calls = append(b.calls, slices.Clone(a))
			if b.fail != "" {
				return nil, []byte("fw-update: " + b.fail + "\n"), errors.New("exit status 1"), true
			}
			if a[0] == "be" && a[1] == "activate" && slices.Contains(a, "-no-reboot") {
				s.mu.Lock()
				s.armed = true
				s.prepared = nil
				s.mu.Unlock()
			}
			if a[0] == "be" && a[1] == "remove" {
				return []byte("destroyed zroot/ROOT/" + a[2] + "\n"), nil, nil, true
			}
			return nil, nil, nil, true
		}
		return inner(ctx, a)
	}
	return b
}

func (b *beEnv) did(verb string) [][]string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out [][]string
	for _, c := range b.calls {
		if len(c) > 1 && c[0] == "be" && c[1] == verb {
			out = append(out, c)
		}
	}
	return out
}

func (b *beEnv) be(name, sel string, args map[string]any) (map[string]any, error) {
	return b.sub.Action(recon.WithActionEnv(context.Background(), b.keepAE()), system.UpdateBEPath, name, nil, sel, args)
}

// keepAE is the environment with keep-auth's calls recorded.
func (b *beEnv) keepAE() *recon.ActionEnv {
	ae := b.ae()
	ae.User = "alice"
	if !b.noKeep {
		ae.KeepAuth = func(forVersion, be string, write bool) ([]string, error) {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.keep = append(b.keep, fmt.Sprintf("keep %s %s %v after %d calls", forVersion, be, write, len(b.calls)))
			return []string{"user alice, group full, with a password", "ssh key ssh-ed25519 ...abc of user alice"}, nil
		}
		ae.DropKeepAuth = func() bool {
			b.mu.Lock()
			defer b.mu.Unlock()
			b.keep = append(b.keep, "drop")
			return true
		}
	}
	if b.runAction != nil {
		ae.RunAction = b.runAction
	}
	ae.CommitsSince = func(rev int) ([]recon.CommitInfo, error) {
		if b.commits != nil {
			return b.commits, nil
		}
		return []recon.CommitInfo{
			{Rev: 11, Time: b.now, Author: "alice", Message: "lan: new subnet", Diff: []schema.RowDiff{{Path: "/ip/address", ID: "x", Op: "add"}}},
			{Rev: 12, Time: b.now, Author: "bob", Message: "firewall tweak", Diff: []schema.RowDiff{{Path: "/firewall/rule", ID: "y", Op: "update"}}},
		}, nil
	}
	return ae
}

func TestBEPinNoteRemove(t *testing.T) {
	b := newBEEnv(t)
	if _, err := b.be("pin", "fw-0.9.0", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := b.be("unpin", "fw-0.9.0", nil); err != nil {
		t.Fatal(err)
	}
	if len(b.did("pin")) != 1 || len(b.did("unpin")) != 1 {
		t.Fatalf("%v", b.calls)
	}
	if _, err := b.be("note", "fw-0.9.0", map[string]any{"text": "  known good  "}); err != nil {
		t.Fatal(err)
	}
	if n := b.did("note")[0]; strings.Join(n, " ") != "be note fw-0.9.0 known good" {
		t.Errorf("%v", n)
	}
	if _, err := b.be("note", "fw-0.9.0", map[string]any{"text": ""}); err != nil {
		t.Fatal(err)
	}
	if n := b.did("note")[1]; strings.Join(n, " ") != "be note fw-0.9.0" {
		t.Errorf("a cleared note: %v", n)
	}
	// Removal: the old one goes, the running and default refuse, a missing one refuses, and an
	// update using the version refuses; each beside the removal that works.
	for _, bad := range []string{"fw-1.0.0", "fw-9.9.9", "fw-../x", ""} {
		if _, err := b.be("remove", bad, nil); err == nil {
			t.Errorf("remove %q went through", bad)
		}
	}
	if n := len(b.did("remove")); n != 0 {
		t.Fatalf("%d removals reached fw-update for refused names", n)
	}
	b.sub.mu.Lock()
	b.sub.loadFlow()
	b.sub.flow.Install = &installState{ID: "q", State: StArmed, BE: "fw-0.8.0"}
	b.sub.mu.Unlock()
	if _, err := b.be("remove", "fw-0.8.0", nil); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Errorf("a version an armed update holds: %v", err)
	}
	b.sub.mu.Lock()
	b.sub.flow.Install = nil
	b.sub.mu.Unlock()
	res, err := b.be("remove", "fw-0.8.0", nil)
	if err != nil || res["removed"] != "fw-0.8.0" {
		t.Fatalf("%v %v", res, err)
	}
	b.fail = "E-UPDATE-BE: zroot/ROOT/fw-0.9.0 is busy"
	if _, err := b.be("remove", "fw-0.9.0", nil); err == nil || !strings.Contains(err.Error(), "is busy") {
		t.Errorf("fw-update's refusal was lost: %v", err)
	}
}

func TestBEActivatePreviewAndTrial(t *testing.T) {
	b := newBEEnv(t)
	// preview=yes lists the commits and does nothing.
	res, err := b.be("activate", "fw-0.9.0", map[string]any{"preview": true})
	if err != nil {
		t.Fatal(err)
	}
	lines, _ := res["preview"].([]string)
	if len(lines) == 0 || !strings.Contains(lines[0], "revision 4") || !strings.Contains(lines[0], "2 commits since") ||
		!strings.Contains(strings.Join(lines, "\n"), "lan: new subnet") || res["needs-ack"] != false {
		t.Fatalf("%q %v", lines, res)
	}
	if len(b.did("activate")) != 0 || b.state() != StIdle {
		t.Fatal("a preview did something")
	}
	// Through a trial it goes the way a retried version does: countdown, hold, then the reboot.
	res, err = b.be("activate", "fw-0.9.0", nil)
	if err != nil {
		t.Fatal(err)
	}
	b.wait()
	a := b.did("activate")
	if len(a) != 1 || !slices.Contains(a[0], "-no-reboot") || slices.Contains(a[0], "-no-trial") || !slices.Contains(a[0], "alice") {
		t.Fatalf("%v", a)
	}
	if res["state"] != StPreparing && res["state"] != StArmed {
		t.Errorf("began in %v", res["state"])
	}
	if b.state() != StArmed || b.sub.Hold() == "" {
		t.Fatalf("state %s, hold %q", b.state(), b.sub.Hold())
	}
	if _, err := b.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	// trial=no boots it with none and reboots nothing.
	b.s.mu.Lock()
	b.s.armed = false
	b.s.mu.Unlock()
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false}); err != nil {
		t.Fatal(err)
	}
	a = b.did("activate")
	if last := a[len(a)-1]; !slices.Contains(last, "-no-trial") || slices.Contains(last, "-no-reboot") {
		t.Errorf("trial=no was run as %v", last)
	}
	if b.state() != StIdle {
		t.Errorf("state %s", b.state())
	}
	// The running version, and a failed one without force, are refused; force goes.
	if _, err := b.be("activate", "fw-1.0.0", nil); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("%v", err)
	}
	b.fail = "fw-0.8.0 failed its trial (the core did not answer): say force=yes to try it anyway"
	if _, err := b.be("activate", "fw-0.8.0", map[string]any{"trial": false}); err == nil || !strings.Contains(err.Error(), "force=yes") {
		t.Errorf("a failed version: %v", err)
	}
	b.fail = ""
	if _, err := b.be("activate", "fw-0.8.0", map[string]any{"trial": false, "force": true}); err != nil {
		t.Fatalf("with force: %v", err)
	}
	if last := b.did("activate"); !slices.Contains(last[len(last)-1], "-force") {
		t.Errorf("force did not reach fw-update: %v", last[len(last)-1])
	}
}

// T-UPD-KEEPAUTH-1 (A-1882): keep-auth=yes carries this box's users and keys over: the preview names
// them in place of what would come back, no ack=auth is needed, and the file is written before
// fw-update makes the version the one to boot. Each refusal has its passing case beside it.
func TestBEActivateKeepAuth(t *testing.T) {
	b := newBEEnv(t)
	b.commits = []recon.CommitInfo{{Rev: 11, Time: b.now, Author: "alice", Message: "carol goes",
		Diff: []schema.RowDiff{{Path: system.UserPath, ID: "c", Name: "carol", Op: "remove"}}}}
	// The control: without keep-auth, the removed user needs ack=auth, and the preview says keep-auth
	// is the other way.
	res, err := b.be("activate", "fw-0.9.0", map[string]any{"preview": true})
	lines := strings.Join(anyLines(res["preview"]), "\n")
	if err != nil || res["needs-ack"] != true || !strings.Contains(lines, "needs ack=auth: user carol was removed") || !strings.Contains(lines, "keep-auth=yes carries") {
		t.Fatalf("without keep-auth: %v %v", lines, err)
	}
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-AUTH") {
		t.Fatalf("without keep-auth or ack: %v", err)
	}
	if len(b.keep) != 0 {
		t.Fatalf("a refused activation touched keep-auth: %v", b.keep)
	}
	// With it, the preview names what is kept, needs nothing, and writes nothing.
	res, err = b.be("activate", "fw-0.9.0", map[string]any{"preview": true, "keep-auth": true})
	lines = strings.Join(anyLines(res["preview"]), "\n")
	if err != nil || res["needs-ack"] != false || strings.Contains(lines, "needs ack=auth") || !strings.Contains(lines, "kept: user alice, group full") || !strings.Contains(lines, "0.9.0 takes this box's users and keys") {
		t.Fatalf("keep-auth preview: %v %v", lines, err)
	}
	if len(b.keep) != 1 || !strings.Contains(b.keep[0], "keep 0.9.0 fw-0.9.0 false") {
		t.Fatalf("the preview: %v", b.keep)
	}
	n := len(b.calls)
	res, err = b.be("activate", "fw-0.9.0", map[string]any{"trial": false, "keep-auth": true})
	if err != nil || res["activated"] != "fw-0.9.0" || res["keep-auth"] == nil {
		t.Fatalf("activate with keep-auth: %v %v", res, err)
	}
	if want := fmt.Sprintf("keep 0.9.0 fw-0.9.0 true after %d calls", n); b.keep[len(b.keep)-1] != want {
		t.Fatalf("the file is written before fw-update is asked: %v, want %s", b.keep, want)
	}
	// An activation without keep-auth takes away a file one before it left.
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false, "ack": []any{"auth"}}); err != nil {
		t.Fatal(err)
	}
	if b.keep[len(b.keep)-1] != "drop" {
		t.Fatalf("without keep-auth the file stays: %v", b.keep)
	}
	// fw-update refusing the activation takes the file away again.
	b.fail = "E-UPDATE-BE: no"
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false, "keep-auth": true}); err == nil {
		t.Fatal("fw-update's refusal was lost")
	}
	if k := b.keep[len(b.keep)-2:]; !strings.Contains(k[0], "true") || k[1] != "drop" {
		t.Fatalf("a refused activation leaves its file: %v", b.keep)
	}
	b.fail = ""
	// Through a trial, and cancelled: the file goes.
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"keep-auth": true}); err != nil {
		t.Fatal(err)
	}
	b.wait()
	if _, err := b.sub.Action(recon.WithActionEnv(context.Background(), b.keepAE()), system.UpdatePath, "cancel", nil, "", nil); err != nil {
		t.Fatal(err)
	}
	if b.keep[len(b.keep)-1] != "drop" {
		t.Fatalf("a cancelled activation leaves its file: %v", b.keep)
	}
	// A version whose config schema is older than this one's can't read the rows: refused here. The
	// control is the same version at this build's schema, above.
	defer func(v int) { configSchema = v }(configSchema)
	configSchema = schema.Version + 1
	b.s.mu.Lock()
	b.s.envs[1].Schema = schema.Version
	b.s.mu.Unlock()
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false, "keep-auth": true}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-KEEPAUTH") || !strings.Contains(err.Error(), "schema version") {
		t.Fatalf("an older schema: %v", err)
	}
	// A core with no keep-auth refuses it rather than ignore it.
	configSchema = schema.Version
	b.noKeep = true
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false, "keep-auth": true}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-KEEPAUTH") {
		t.Fatalf("no keep-auth here: %v", err)
	}
}

func anyLines(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		var out []string
		for _, i := range x {
			out = append(out, fmt.Sprint(i))
		}
		return out
	}
	return nil
}

// What an activation would bring back is flagged, and needs ack=auth: a removed user, a changed
// password, a removed key. Everything else in the commits is listed and needs nothing. Each flagged
// kind has the unflagged near-miss beside it.
func TestBEActivatePreviewFlagsAuthChanges(t *testing.T) {
	d := func(path, op string, fields ...schema.FieldDiff) schema.RowDiff {
		return schema.RowDiff{Path: path, ID: "id", Name: "carol", Op: op, Fields: fields}
	}
	be := bootenv.BE{Name: "fw-0.9.0", Version: "0.9.0", ConfigRevision: 4}
	tv := func(b bool) schema.Value { v, _ := schema.Bool.Normalize(b); return v }
	cases := []struct {
		name     string
		diff     schema.RowDiff
		restored bool
		lost     bool
	}{
		{"a user removed", d(system.UserPath, "remove"), true, false},
		{"a user added", d(system.UserPath, "add"), false, true},
		{"a password changed", d(system.UserPath, "update", schema.FieldDiff{Name: "password"}), true, false},
		{"another user field changed", d(system.UserPath, "update", schema.FieldDiff{Name: "inactivity-timeout"}), false, false},
		{"a user disabled", d(system.UserPath, "update", schema.FieldDiff{Name: "disabled", New: tv(true)}), true, false},
		{"a user enabled", d(system.UserPath, "update", schema.FieldDiff{Name: "disabled", New: tv(false)}), false, false},
		{"a group changed", d(system.UserPath, "update", schema.FieldDiff{Name: "group"}), true, false},
		{"an ssh key removed", d(system.SSHKeyPath, "remove"), true, false},
		{"a root key removed", d(system.RootKeyPath, "remove"), true, false},
		{"a key added", d(system.SSHKeyPath, "add"), false, true},
		{"a firewall rule removed", d("/firewall/rule", "remove"), false, false},
		{"an address added", d("/ip/address", "add"), false, false},
	}
	for _, c := range cases {
		p := previewOf(be, 12, []recon.CommitInfo{{Rev: 9, Author: "alice", Time: time.Now(), Diff: []schema.RowDiff{c.diff}}})
		if (len(p.Restored) > 0) != c.restored || (len(p.Lost) > 0) != c.lost {
			t.Errorf("%s: restored %v, lost %v", c.name, p.Restored, p.Lost)
		}
	}
}

func TestBEActivateNeedsAckForAuth(t *testing.T) {
	b := newBEEnv(t)
	ae := b.ae()
	ae.User = "alice"
	ae.CommitsSince = func(int) ([]recon.CommitInfo, error) {
		return []recon.CommitInfo{{Rev: 11, Author: "alice", Message: "remove carol", Time: b.now,
			Diff: []schema.RowDiff{{Path: system.UserPath, ID: "u", Name: "carol", Op: "remove"}}}}, nil
	}
	run := func(args map[string]any) (map[string]any, error) {
		return b.sub.Action(recon.WithActionEnv(context.Background(), ae), system.UpdateBEPath, "activate", nil, "fw-0.9.0", args)
	}
	_, err := run(map[string]any{"trial": false})
	if err == nil || !strings.Contains(err.Error(), "E-UPDATE-AUTH") || !strings.Contains(err.Error(), "user carol was removed") {
		t.Fatalf("%v", err)
	}
	if len(b.did("activate")) != 0 {
		t.Fatal("fw-update was run before the acknowledgement")
	}
	res, err := run(map[string]any{"preview": true})
	if err != nil || res["needs-ack"] != true {
		t.Fatalf("%v %v", res, err)
	}
	if _, err := run(map[string]any{"trial": false, "ack": []any{"auth"}}); err != nil {
		t.Fatalf("with ack=auth: %v", err)
	}
	if len(b.did("activate")) != 1 {
		t.Fatal("the acknowledged activation did not run")
	}
	// An acknowledgement for something else is not this one.
	if _, err := run(map[string]any{"trial": false, "ack": []any{"no-backup"}}); err == nil {
		t.Error("another acknowledgement counted")
	}
	// A version too far behind to list is not activated unlooked at.
	ae.CommitsSince = func(int) ([]recon.CommitInfo, error) {
		return nil, recon.ErrViewTooBig
	}
	if _, err := run(map[string]any{"trial": false}); err == nil || !strings.Contains(err.Error(), "cannot be listed") {
		t.Errorf("%v", err)
	}
}

// verify with no file, or deep, is the running version against its release's file list.
func TestVerifyRunningRoot(t *testing.T) {
	b := newBEEnv(t)
	out := `{"be":"fw-1.0.0","deep":true,"listed":120,"problems":[]}`
	b.sub.o.Exec = wrapExec(b.fw.exec, func(a []string) ([]byte, []byte, error, bool) {
		if a[0] == "verify-be" {
			b.mu.Lock()
			b.calls = append(b.calls, a)
			b.mu.Unlock()
			if b.fail != "" {
				return []byte(b.fail), []byte("fw-update: 2 differences"), errors.New("exit status 1"), true
			}
			return []byte(out), nil, nil, true
		}
		return nil, nil, nil, false
	})
	res, err := b.action("verify", map[string]any{"deep": true})
	if err != nil || res["checked"] != 120 || res["deep"] != true {
		t.Fatalf("%v %v", res, err)
	}
	if c := b.calls[len(b.calls)-1]; !slices.Contains(c, "-deep") {
		t.Errorf("%v", c)
	}
	// deep with a file named is still the running root: the file is not what deep looks at.
	n := len(b.calls)
	if _, err := b.action("verify", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "deep": true}); err != nil || len(b.calls) != n+1 || !slices.Contains(b.calls[n], "-deep") {
		t.Fatalf("deep with a file: %v %v", err, b.calls[n:])
	}
	if _, err := b.action("verify", nil); err != nil {
		t.Fatalf("a shallow one: %v", err)
	}
	if c := b.calls[len(b.calls)-1]; slices.Contains(c, "-deep") {
		t.Errorf("%v", c)
	}
	b.fail = `{"be":"fw-1.0.0","deep":true,"listed":120,"problems":["sbin/init: sha256 differs","etc/x: isn't in the release's file list"]}`
	if _, err := b.action("verify", map[string]any{"deep": true}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-VERIFY") || !strings.Contains(err.Error(), "sbin/init") || !strings.Contains(err.Error(), "2 places") {
		t.Errorf("%v", err)
	}
	// A version with no list says so and is not an error.
	b.fail = ""
	out = `{"be":"fw-1.0.0","deep":false,"listed":0,"problems":[],"diff":["M\t/etc/motd"],"no-list":"no file list was kept for fw-1.0.0"}`
	res, err = b.action("verify", nil)
	if err != nil || !strings.Contains(res["note"].(string), "no file list") || len(res["changed-since-image"].([]string)) != 1 {
		t.Errorf("%v %v", res, err)
	}
}

func wrapExec(inner ExecFunc, f func([]string) ([]byte, []byte, error, bool)) ExecFunc {
	return func(ctx context.Context, name string, args ...string) ([]byte, []byte, error) {
		if o, e, err, ok := f(args); ok {
			return o, e, err
		}
		return inner(ctx, name, args...)
	}
}

// Activating or removing a version needs rollback as well as update (A-1409): an actor with update alone
// is refused, and one with both goes through to the subsystem. Pinning and a note need only update.
func TestBEActionsNeedRollback(t *testing.T) {
	b := newBEEnv(t)
	updOnly := commit.Actor{User: "u", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermUpdate: true}}
	both := commit.Actor{User: "r", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true, commit.PermUpdate: true, commit.PermRollback: true}}
	b.s.envs = append(b.s.envs, bootenv.BE{Name: "fw-0.7.0", Version: "0.7.0", State: "committed"})
	run := func(a commit.Actor, name string, args map[string]any) error {
		_, err := b.box.Engine.RunAction(context.Background(), a, system.UpdateBEPath, "fw-0.7.0", name, args)
		return err
	}
	for _, name := range []string{"activate", "remove"} {
		args := map[string]any{}
		if name == "activate" {
			args["trial"] = false // remove has no such argument, and an undeclared one is refused first
		}
		err := run(updOnly, name, args)
		if err == nil || !strings.Contains(err.Error(), "rollback") {
			t.Errorf("%s with update alone: %v", name, err)
		}
	}
	if len(b.did("activate"))+len(b.did("remove")) != 0 {
		t.Fatal("a refused action reached fw-update")
	}
	for _, name := range []string{"pin", "unpin", "note"} {
		if err := run(updOnly, name, nil); err != nil {
			t.Errorf("%s with update alone: %v", name, err)
		}
	}
	if err := run(both, "remove", nil); err != nil {
		t.Errorf("remove with both: %v", err)
	}
	if err := run(both, "activate", map[string]any{"trial": false}); err != nil {
		t.Errorf("activate with both: %v", err)
	}
	_ = testbox.F{}
}

// The engine's list of commits since a revision: only the applied ones after it, oldest first, each
// with its diff; a dry run and a revision at or before the one asked for are not in it.
func TestEngineListsCommitsSince(t *testing.T) {
	e, _ := installEnv(t)
	base := e.ae().Revision()
	e.commitOne(false)
	e.commitOne(true) // a dry run makes no commit
	e.commitOne(false)
	mid := e.ae().Revision()
	e.commitOne(false)
	got, err := e.ae().CommitsSince(base)
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %d", err, len(got))
	}
	for i := 1; i < len(got); i++ {
		if got[i].Rev <= got[i-1].Rev {
			t.Fatalf("not oldest first: %d then %d", got[i-1].Rev, got[i].Rev)
		}
	}
	if len(got[0].Diff) == 0 || got[0].Diff[0].Path != system.UpdatePath || got[0].Author == "" {
		t.Errorf("%+v", got[0])
	}
	if got, _ := e.ae().CommitsSince(mid); len(got) != 1 {
		t.Errorf("since the middle one: %d", len(got))
	}
	if got, _ := e.ae().CommitsSince(e.ae().Revision()); len(got) != 0 {
		t.Errorf("since now: %d", len(got))
	}
	// An actor that can't read gets nothing.
	noRead := commit.Actor{User: "n", Via: "api", Perms: map[commit.Perm]bool{}}
	if _, err := e.box.Engine.ActionEnv(noRead).CommitsSince(0); err == nil {
		t.Error("an actor with no read permission listed the commits")
	}
}

// self-test reboots the box, so it is refused without confirm=yes and on a box that is not idle; the
// control is the confirmed call on an idle one.
func TestSelfTestAction(t *testing.T) {
	b := newBEEnv(t)
	var asked [][]string
	b.sub.o.Exec = wrapExec(b.fw.exec, func(a []string) ([]byte, []byte, error, bool) {
		if a[0] == "self-test" {
			asked = append(asked, a)
			return []byte("self-test: the box will reboot now\n"), nil, nil, true
		}
		return nil, nil, nil, false
	})
	if _, err := b.action("self-test", nil); err == nil || !strings.Contains(err.Error(), "confirm=yes") {
		t.Fatalf("%v", err)
	}
	if _, err := b.action("self-test", map[string]any{"confirm": false}); err == nil {
		t.Fatal("confirm=no started it")
	}
	if len(asked) != 0 {
		t.Fatal("fw-update was run without a confirmation")
	}
	// Busy: an update is prepared.
	if _, err := b.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	b.wait()
	if _, err := b.action("self-test", map[string]any{"confirm": true}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Fatalf("with an update prepared: %v", err)
	}
	if len(asked) != 0 {
		t.Fatal("fw-update was run on a busy box")
	}
	if _, err := b.action("cancel", nil); err != nil {
		t.Fatal(err)
	}
	// A download in progress is the core's state alone: fw-update still says idle.
	b.sub.mu.Lock()
	b.sub.loadFlow()
	b.sub.flow.Install = &installState{ID: "d", State: StDownloading}
	b.sub.mu.Unlock()
	if _, err := b.action("self-test", map[string]any{"confirm": true}); err == nil || !strings.Contains(err.Error(), "downloading") {
		t.Fatalf("with a download in progress: %v", err)
	}
	b.sub.mu.Lock()
	b.sub.flow.Install = nil
	b.sub.mu.Unlock()
	res, err := b.action("self-test", map[string]any{"confirm": true})
	if err != nil || res["state"] != "rebooting" || len(asked) != 1 || asked[0][1] != "-yes" {
		t.Fatalf("%v %v %v", res, err, asked)
	}
}

// An activation is refused while an install here is preparing, prepared, scheduled, armed or
// rebooting: its trial would boot over it, and the activation would do nothing, unsaid (UPD-PAIR-ABORT-1).
// Controls: a failed or check-only install doesn't stop it, and neither does none.
func TestBEActivateRefusedWhileAnInstallIsUnderway(t *testing.T) {
	b := newBEEnv(t)
	for _, state := range []string{StPreparing, StPrepared, StScheduled, StArmed, StRebooting, StDownloading} {
		b.sub.mu.Lock()
		b.sub.loadFlow()
		b.sub.flow.Install = &installState{ID: "q", State: state, BE: "fw-1.1.0", Version: "1.1.0"}
		b.sub.mu.Unlock()
		for _, args := range []map[string]any{{"trial": false}, nil} {
			_, err := b.be("activate", "fw-0.9.0", args)
			if err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") || !strings.Contains(err.Error(), "an install of 1.1.0 is "+state) {
				t.Errorf("%s, %v: %v", state, args, err)
			}
		}
		if len(b.did("activate")) != 0 {
			t.Fatalf("%s: the activation reached fw-update", state)
		}
		// A preview changes nothing, so it is allowed to look.
		if _, err := b.be("activate", "fw-0.9.0", map[string]any{"preview": true}); err != nil {
			t.Errorf("%s: preview: %v", state, err)
		}
	}
	for name, in := range map[string]*installState{"failed": {ID: "q", State: StFailed}, "a check": {ID: "q", State: StPreparing, Check: true}, "none": nil} {
		b.sub.mu.Lock()
		b.sub.flow.Install = in
		b.sub.mu.Unlock()
		if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false}); err != nil {
			t.Errorf("control, %s: %v", name, err)
		}
	}
}

// Accepting a watchdog timer (A-2375) is on the audit trail before fw-update is asked, by the actor,
// and refused when the entry can't be written. Control: with the audit working it runs fw-update.
func TestSelfTestAcceptAction(t *testing.T) {
	b := newBEEnv(t)
	var asked [][]string
	b.sub.o.Exec = wrapExec(b.fw.exec, func(a []string) ([]byte, []byte, error, bool) {
		if a[0] == "self-test" {
			asked = append(asked, a)
			return []byte("it87_wdt accepted as this board's watchdog\n"), nil, nil, true
		}
		return nil, nil, nil, false
	})
	// The audit can't be written: nothing is accepted.
	ae := b.ae()
	ae.User = "alice"
	ae.Audit = func(string, string, string) error { return errors.New("disk full") }
	_, err := b.sub.Action(recon.WithActionEnv(context.Background(), ae), system.UpdatePath, "self-test", nil, "", map[string]any{"accept": "it87_wdt"})
	if err == nil || len(asked) != 0 {
		t.Fatalf("accepted with no audit entry: %v %v", err, asked)
	}
	// With confirm it is the wrong call.
	if _, err := b.action("self-test", map[string]any{"accept": "it87_wdt", "confirm": true}); err == nil || len(asked) != 0 {
		t.Fatalf("accept with confirm: %v %v", err, asked)
	}
	res, err := b.action("self-test", map[string]any{"accept": "it87_wdt"})
	if err != nil || res["accepted"] != "it87_wdt" {
		t.Fatalf("%v %v", res, err)
	}
	if len(asked) != 1 || strings.Join(asked[0], " ") != "self-test accept it87_wdt alice" {
		t.Fatalf("%v", asked)
	}
	if !b.box.HasAudit("update.self-test-accept") {
		t.Error("the acceptance is not in the audit log")
	}
}

// Accepting a timer empties the status cache, so the next status read asks fw-update and shows the
// acceptance at once (A-2724). Controls: a refused acceptance leaves the cache as it was.
func TestSelfTestAcceptEmptiesTheStatusCache(t *testing.T) {
	b := newBEEnv(t)
	fail := false
	b.sub.o.Exec = wrapExec(b.fw.exec, func(a []string) ([]byte, []byte, error, bool) {
		if a[0] == "self-test" && a[1] == "accept" {
			if fail {
				return nil, []byte("E-UPDATE-SELFTEST-ACCEPT: not yet"), errors.New("exit status 1"), true
			}
			return []byte("accepted\n"), nil, nil, true
		}
		return nil, nil, nil, false
	})
	cached := func() bool {
		b.sub.mu.Lock()
		defer b.sub.mu.Unlock()
		return b.sub.snap.St != nil
	}
	b.sub.mu.Lock()
	b.sub.snap = snapshot{St: &box.Status{Version: "stale"}}
	b.sub.mu.Unlock()
	fail = true
	if _, err := b.action("self-test", map[string]any{"accept": "it87_wdt"}); err == nil {
		t.Fatal("the refused acceptance went through")
	}
	if !cached() {
		t.Error("a refused acceptance emptied the cache")
	}
	fail = false
	if _, err := b.action("self-test", map[string]any{"accept": "it87_wdt"}); err != nil {
		t.Fatal(err)
	}
	if cached() {
		t.Error("the status cache still holds the record from before the acceptance")
	}
}

// An activation while a commit waits for /confirm is refused up front, with nothing run or armed; the
// control is the same activation with nothing waiting.
func TestBEActivateRefusedWhileConfirmWaits(t *testing.T) {
	b := newBEEnv(t)
	ae := b.keepAE()
	waiting := true
	ae.ConfirmWaiting = func() bool { return waiting }
	run := func() (map[string]any, error) {
		return b.sub.Action(recon.WithActionEnv(context.Background(), ae), system.UpdateBEPath, "activate", nil, "fw-0.9.0", map[string]any{"trial": false})
	}
	_, err := run()
	if err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") || !strings.Contains(err.Error(), "its confirmation") {
		t.Fatalf("not refused: %v", err)
	}
	if len(b.did("activate")) != 0 || b.state() != StIdle {
		t.Fatalf("something ran: %v, state %s", b.did("activate"), b.state())
	}
	waiting = false
	if _, err := run(); err != nil {
		t.Fatalf("control, nothing waiting: %v", err)
	}
	if len(b.did("activate")) != 1 {
		t.Fatal("control did not activate")
	}
}

// Revert of an unconfirmed version goes back to the version before it, with its config as it was:
// held to what activate asks, and a commit made meanwhile carries the warning.
func TestRevertOfAnUnconfirmedVersionAsksFirst(t *testing.T) {
	b := newBEEnv(t)
	b.s.mu.Lock()
	b.s.unconfirmed = true
	b.s.mu.Unlock()
	ae := b.ae()
	ae.User = "alice"
	ae.CommitsSince = func(int) ([]recon.CommitInfo, error) {
		return []recon.CommitInfo{{Rev: 11, Author: "alice", Message: "remove carol", Time: b.now,
			Diff: []schema.RowDiff{{Path: system.UserPath, ID: "u", Name: "carol", Op: "remove"}}}}, nil
	}
	run := func(args map[string]any) (map[string]any, error) {
		return b.sub.Action(recon.WithActionEnv(context.Background(), ae), system.UpdatePath, "revert", nil, "", args)
	}
	_, err := run(nil)
	if err == nil || !strings.Contains(err.Error(), "E-UPDATE-AUTH") || !strings.Contains(err.Error(), "carol") {
		t.Fatalf("revert with no acknowledgement: %v", err)
	}
	if b.s.reverted != 0 {
		t.Fatal("fw-update revert ran before the acknowledgement")
	}
	res, err := run(map[string]any{"preview": true})
	if err != nil || res["needs-ack"] != true || b.s.reverted != 0 {
		t.Fatalf("preview: %v %v", res, err)
	}
	if _, err := run(map[string]any{"ack": []any{"no-backup"}}); err == nil {
		t.Error("another acknowledgement counted")
	}
	if _, err := run(map[string]any{"ack": []any{"auth"}}); err != nil || b.s.reverted != 1 {
		t.Fatalf("acknowledged: %v (%d)", err, b.s.reverted)
	}
	// Control: when nothing is restored the revert needs no acknowledgement.
	ae.CommitsSince = func(int) ([]recon.CommitInfo, error) { return nil, nil }
	if _, err := run(nil); err != nil || b.s.reverted != 2 {
		t.Fatalf("nothing restored: %v (%d)", err, b.s.reverted)
	}
	// A commit while unconfirmed carries the warning; with the state idle it does not.
	b.sub.refreshStatus(context.Background())
	if note := b.sub.TrialNote(); !strings.Contains(note, "never confirmed") || !strings.Contains(note, "1.1.0") {
		t.Errorf("no warning for an unconfirmed version: %q", note)
	}
	b.s.mu.Lock()
	b.s.unconfirmed = false
	b.s.mu.Unlock()
	b.sub.refreshStatus(context.Background())
	if note := b.sub.TrialNote(); note != "" {
		t.Errorf("a warning with nothing on trial: %q", note)
	}
}

// Safe mode is refused up front as a waiting confirm is; a keep-auth activation that fails at its
// arm leaves no file. Each has its passing case beside it.
func TestBEActivateRefusedInSafeModeAndFailedKeepAuthIsDropped(t *testing.T) {
	b := newBEEnv(t)
	ae := b.keepAE()
	held := true
	ae.SafeModeHeld = func() bool { return held }
	run := func(args map[string]any) (map[string]any, error) {
		return b.sub.Action(recon.WithActionEnv(context.Background(), ae), system.UpdateBEPath, "activate", nil, "fw-0.9.0", args)
	}
	if _, err := run(map[string]any{"trial": false}); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") || !strings.Contains(err.Error(), "safe mode") {
		t.Fatalf("safe mode: %v", err)
	}
	if len(b.did("activate")) != 0 {
		t.Fatal("something ran in safe mode")
	}
	held = false
	if _, err := run(map[string]any{"trial": false}); err != nil {
		t.Fatalf("control: %v", err)
	}
	// An arm that fails after the file was written: the system's own environment drops it.
	b.sub.SetPairEnv(b.keepAE)
	b.fail = "E-UPDATE-BE: no"
	n := len(b.keep)
	if _, err := run(map[string]any{"keep-auth": true}); err != nil {
		t.Fatal(err)
	}
	b.wait()
	b.sub.mu.Lock()
	state := ""
	if b.sub.flow.Install != nil {
		state = b.sub.flow.Install.State
	}
	b.sub.mu.Unlock()
	if !slices.ContainsFunc(b.keep[n:], func(k string) bool { return strings.HasPrefix(k, "keep") && strings.Contains(k, "true") }) {
		t.Fatalf("control: the file was not written: %v (state %s)", b.keep, state)
	}
	if b.keep[len(b.keep)-1] != "drop" {
		t.Fatalf("a failed activation leaves its keep-auth file: %v (state %s)", b.keep, state)
	}
}

// The core refuses to remove the version fw-update has prepared, as it does one an install names.
func TestBERemoveRefusesAPreparedVersion(t *testing.T) {
	b := newBEEnv(t)
	b.s.mu.Lock()
	b.s.prepared = &box.Prepared{BE: "fw-0.8.0", Version: "0.8.0"}
	b.s.mu.Unlock()
	if _, err := b.be("remove", "fw-0.8.0", nil); err == nil || !strings.Contains(err.Error(), "E-UPDATE-BUSY") {
		t.Fatalf("a prepared version: %v", err)
	}
	if len(b.did("remove")) != 0 {
		t.Fatal("fw-update was asked to remove it")
	}
	b.s.mu.Lock()
	b.s.prepared = nil
	b.s.mu.Unlock()
	if _, err := b.be("remove", "fw-0.8.0", nil); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// A version whose config schema nobody recorded (the installer's own boot environment) may not read
// the file keep-auth writes, so it is refused as an older one is. The control is the same
// version with its schema recorded, which the preview lists as kept.
func TestBEActivateKeepAuthRefusesAnUnrecordedSchema(t *testing.T) {
	b := newBEEnv(t)
	args := map[string]any{"preview": true, "keep-auth": true}
	if _, err := b.be("activate", "fw-0.9.0", args); err != nil {
		t.Fatalf("control, schema recorded: %v", err)
	}
	b.s.mu.Lock()
	b.s.envs[1].Schema = 0
	b.s.mu.Unlock()
	for _, a := range []map[string]any{args, {"trial": false, "keep-auth": true}, {"keep-auth": true}} {
		res, err := b.be("activate", "fw-0.9.0", a)
		if err == nil || !strings.Contains(err.Error(), "E-UPDATE-KEEPAUTH") || !strings.Contains(err.Error(), "not known") {
			t.Fatalf("an unrecorded schema: %v %v", res, err)
		}
	}
	if len(b.keep) != 1 { // the control's preview only
		t.Fatalf("a refused activation touched keep-auth: %v", b.keep)
	}
	// Without keep-auth the same version is activated as before: its own users need ack=auth.
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"trial": false}); err != nil && strings.Contains(err.Error(), "KEEPAUTH") {
		t.Fatalf("no keep-auth, no refusal: %v", err)
	}
}

// An activation through a trial takes the acknowledgements install takes. With a
// backup target that cannot be reached it fails at the backup naming ack=no-backup (the control), and
// with the acknowledgement it goes ahead; degraded-pool reaches fw-update and no-backup never does.
func TestBEActivateThroughATrialTakesAcknowledgements(t *testing.T) {
	b := newBEEnv(t)
	c := b.box.Candidate(b.act)
	b.box.Add(b.act, c, system.BackupTargetPath, testbox.F{"name": "offsite"})
	b.box.MustApply(b.act, c)
	b.runAction = func(_ context.Context, path, _, name string, _ map[string]any) (map[string]any, error) {
		return nil, errors.New("sftp: connection refused")
	}
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"ack": []any{"auth"}}); err != nil {
		t.Fatal(err)
	}
	b.wait()
	st := b.status()["state"].(string)
	if !strings.Contains(st, "connection refused") || !strings.Contains(st, "ack=no-backup") || len(b.did("activate")) != 0 {
		t.Fatalf("control: a failed push stops it: %q %v", st, b.did("activate"))
	}
	if _, err := b.be("activate", "fw-0.9.0", map[string]any{"ack": []any{"auth", "no-backup", "degraded-pool"}}); err != nil {
		t.Fatal(err)
	}
	b.wait()
	got := b.did("activate")
	if len(got) != 1 {
		t.Fatalf("activations: %v (state %v)", got, b.status()["state"])
	}
	if !slices.Contains(got[0], "degraded-pool") || slices.Contains(got[0], "no-backup") || slices.Contains(got[0], "auth") {
		t.Errorf("fw-update was passed %v", got[0])
	}
	// And without degraded-pool, fw-update is not told it.
	b2 := newBEEnv(t)
	if _, err := b2.be("activate", "fw-0.9.0", map[string]any{"ack": []any{"auth"}}); err != nil {
		t.Fatal(err)
	}
	b2.wait()
	if g := b2.did("activate"); len(g) != 1 || slices.Contains(g[0], "degraded-pool") {
		t.Errorf("no acknowledgement given: %v", g)
	}
}

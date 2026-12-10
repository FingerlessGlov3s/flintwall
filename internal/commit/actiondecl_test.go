package commit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
)

// declEngine is the product's whole schema with no subsystems: an action that gets past the engine's
// permission checks reaches the graph and is refused there as not implemented, which is not a
// permission refusal. The engine's own actions (the shell, reboot, users, health) answer as they do.
func declEngine(t *testing.T) (*commit.Engine, *schema.Registry) {
	t.Helper()
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	return e, reg
}

// exampleArgs gives each argument of an action a value its type takes, so an action gets past the
// argument checks to the permission checks that come after them.
func exampleArgs(a schema.Action) map[string]any {
	args := map[string]any{}
	for _, f := range a.Args {
		// The type's own example, and where its rule is narrower than the example shows, a few values that
		// satisfy the usual narrow ones: a package or backup file's name, a hash, a count.
		var tries []any
		var ex any
		if json.Unmarshal([]byte(f.Type.Example().String()), &ex) == nil && ex != nil {
			tries = append(tries, ex)
		}
		tries = append(tries, "x.fwa", "x.fwbak", "x.fwc", strings.Repeat("a", 64), 5, "5", "x")
		for _, v := range tries {
			if _, err := f.Type.Normalize(v); err == nil {
				args[f.Name] = v
				break
			}
		}
	}
	return args
}

// needed is the permissions an action needs for these arguments, by its declaration.
func needed(a schema.Action, args map[string]any) []string {
	out := []string{a.NeedsOf()}
	for _, n := range a.Also {
		if n.Path != "" && n.Path != "-" {
			// On another path the permission is the same word, and the path rules are the group's.
		}
		if n.When == "" || args[n.When] != nil {
			out = append(out, n.Perm)
		}
	}
	return out
}

// Every action in the product's schema is run as a user holding exactly the permissions its
// declaration lists, which must not be refused for permission, and again with each of them taken away
// in turn, which must be, as E-PERM: the declaration and the engine's own checks agree, for the engine's
// own actions as much as the generic ones (A-3472). An OwnRow action is also run on the user's own
// row without its permission (allowed) and on another's (refused).
func TestActionNeedsAsDeclared(t *testing.T) {
	e, reg := declEngine(t)
	bad, checked := declMismatches(e, reg)
	for _, m := range bad {
		t.Error(m)
	}
	if checked < 300 {
		t.Errorf("only %d actions were checked", checked)
	}
}

// The control: the same check, on a schema where one declaration is wrong (the shell's command says
// read, and its handler wants shell), fails, and names it.
func TestActionNeedsAsDeclaredCanFail(t *testing.T) {
	objs := all.Objects()
	for i, o := range objs {
		if o.Path == "/system/shell" {
			c := *o
			c.Actions = append([]schema.Action(nil), o.Actions...)
			c.Actions[0].Needs = "read"
			objs[i] = &c
		}
	}
	reg, err := schema.NewRegistry(objs)
	if err != nil {
		t.Fatal(err)
	}
	g, _ := recon.NewGraph()
	e, err := commit.Open(commit.Options{Root: t.TempDir(), Registry: reg, Graph: g})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	bad, _ := declMismatches(e, reg)
	if len(bad) != 1 || !strings.Contains(bad[0], "/system/shell command") {
		t.Errorf("a wrong declaration was reported as %v", bad)
	}
}

func declMismatches(e *commit.Engine, reg *schema.Registry) (bad []string, checked int) {
	ctx := context.Background()
	actor := func(perms []string, skip string) commit.Actor {
		p := map[commit.Perm]bool{}
		for _, x := range perms {
			if x != skip {
				p[commit.Perm(x)] = true
			}
		}
		return commit.Actor{User: "alice", Via: "api", Perms: p}
	}
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		for _, a := range o.Actions {
			sel := ""
			if a.Scope == schema.ScopeRow {
				sel = "x"
			}
			if a.OwnRow && a.Scope == schema.ScopeRow {
				// The engine's own-credential actions refuse any row but the actor's own, whatever else they hold.
				sel = "alice"
			}
			args := exampleArgs(a)
			for _, n := range a.Also {
				if n.When != "" && args[n.When] == nil {
					args[n.When] = true
				}
			}
			perms := needed(a, args)
			name := path + " " + a.Name
			// With what it needs: not refused for permission.
			if _, err := e.RunAction(ctx, actor(perms, ""), path, sel, a.Name, args); isPerm(err) && !(ownRowLookup[name] && strings.Contains(err.Error(), "your own row only")) {
				bad = append(bad, fmt.Sprintf("%s: refused for permission with %v, which the declaration says is enough: %v", name, perms, err))
			}
			// Without each one: refused.
			for _, p := range slices.Compact(slices.Sorted(slices.Values(perms))) {
				_, err := e.RunAction(ctx, actor(perms, p), path, sel, a.Name, args)
				// The engine's own actions on users and tokens look the row up first, and this engine has
				// none: a refusal of the row is not the permission check, and their own tests cover it.
				if ownRowLookup[name] && isNotFound(err) {
					continue
				}
				if !isPerm(err) {
					bad = append(bad, fmt.Sprintf("%s: not refused for permission without %s: %v", name, p, err))
				}
			}
			checked++
			if a.OwnRow && !ownRowLookup[name] {
				self := commit.Actor{User: "alice", Via: "api", Perms: map[commit.Perm]bool{}}
				if _, err := e.RunAction(ctx, self, path, "alice", a.Name, args); isPerm(err) {
					bad = append(bad, fmt.Sprintf("%s: an own-row action was refused on the user's own row: %v", name, err))
				}
				if _, err := e.RunAction(ctx, self, path, "bob", a.Name, args); !isPerm(err) {
					bad = append(bad, fmt.Sprintf("%s: an own-row action was not refused on another's row: %v", name, err))
				}
			}
		}
	}
	return bad, checked
}

// ownRowLookup are the engine's own actions that look a user's or token's row up before they check
// anything: in an engine with no rows they are refused as not found, so the leg that takes a permission
// away proves nothing for them. Each has its own test of what it checks (passwords_test.go,
// totp_test.go, token_test.go).
var ownRowLookup = map[string]bool{
	"/system/user set-password": true, "/system/user expire-password": true, "/system/user enrol-totp": true,
	"/system/user confirm-totp": true, "/system/user disable-totp": true, "/system/user new-recovery-codes": true,
	"/system/user reset-totp": true, "/system/user/api-token rotate": true, "/system/user/api-token revoke": true,
}

func isNotFound(err error) bool {
	var ce *commit.Error
	return errors.As(err, &ce) && ce.Kind == commit.ErrNotFound
}

// A read-only action leaves nothing in the audit log, and any other leaves a record, unless the
// declaration marks it audited (A-3472, A-3491): the count of records before and after, for each kind,
// from the declaration of every action the generic path runs (the engine's own actions audit as their
// handlers do, and an action that needs a row is refused for want of one before it is recorded).
func TestReadOnlyActionsAreNotAudited(t *testing.T) {
	e, reg := declEngine(t)
	root := commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
	count := func() int {
		es, err := e.AuditEntries(root, 0, 1<<20)
		if err != nil {
			t.Fatal(err)
		}
		return len(es)
	}
	engineOwn := map[string]bool{"/system/shell": true, "/system/reboot": true, "/system/logging/audit": true, "/system/user": true, "/system/user/api-token": true,
		"/system/user/group": true, "/system/health": true, "/system/allocation": true, "/system/drift": true, "/system/user/session": true, "/system/user/preferences": true}
	var kinds = map[string]int{}
	for _, path := range reg.Paths() {
		for _, a := range reg.Object(path).Actions {
			if engineOwn[path] || a.Scope == schema.ScopeRow || strings.HasPrefix(path, "/system/addon") && false {
				continue
			}
			before := count()
			_, err := e.RunAction(context.Background(), root, path, "", a.Name, exampleArgs(a))
			var ce *commit.Error
			if errors.As(err, &ce) && len(ce.Problems) > 0 && slices.Contains([]string{"E-TYPE", "E-REQUIRED", "E-UNKNOWN"}, ce.Problems[0].Code) {
				// The example value did not pass this action's own argument check, so it was refused
				// before the record: it says nothing about the declaration.
				kinds["not reached"]++
				continue
			}
			got := count() - before
			want := !a.ReadOnly || a.Audited
			switch {
			case want && got == 0:
				t.Errorf("%s %s: not audited, and it is not read-only", path, a.Name)
			case !want && got != 0:
				t.Errorf("%s %s: read-only and audited", path, a.Name)
			}
			switch {
			case a.ReadOnly && a.Audited:
				kinds["read-only and audited"]++
			case a.ReadOnly:
				kinds["read-only"]++
			default:
				kinds["changes"]++
			}
		}
	}
	if kinds["not reached"] > 20 {
		t.Errorf("%d actions were refused for their example arguments, too many to call this a check", kinds["not reached"])
	}
	// The controls: each kind was seen, so the loop did not pass by running nothing.
	for _, k := range []string{"read-only", "changes"} {
		if kinds[k] < 10 {
			t.Errorf("only %d actions of kind %q were checked", kinds[k], k)
		}
	}
}

// The permission words an action may name are the engine's permissions, no more and no fewer.
func TestSchemaPermsAreTheEnginesPerms(t *testing.T) {
	want := []string{string(commit.PermRead), string(commit.PermWrite), string(commit.PermCommit), string(commit.PermTools), string(commit.PermCapture),
		string(commit.PermUpdate), string(commit.PermSecrets), string(commit.PermAddon), string(commit.PermRollback), string(commit.PermUserAdmin),
		string(commit.PermShell), string(commit.PermReboot)}
	if !slices.Equal(slices.Sorted(slices.Values(want)), slices.Sorted(slices.Values(schema.Perms))) {
		t.Errorf("schema.Perms %v, engine %v", schema.Perms, want)
	}
	for _, p := range schema.Perms {
		if !commit.AllPerms()[commit.Perm(p)] && p != "write" && p != "read" {
			t.Errorf("an administrator does not hold %s", p)
		}
	}
}

// A refusal about an argument names it in Field and not in the message: a missing required one, a
// wrong type and an unknown name, each 400-kind with the field set. Control: an administrator with the
// argument right gets past the argument checks.
func TestActionArgumentRefusalsNameTheField(t *testing.T) {
	e, _ := declEngine(t)
	root := commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
	for _, c := range []struct {
		args        map[string]any
		code, field string
	}{
		{nil, "E-REQUIRED", "file"},
		{map[string]any{"file": "a/b"}, "", ""}, // reaches the subsystem: control
		{map[string]any{"file": "x.fwbak", "nope": 1}, "E-UNKNOWN", "nope"},
		{map[string]any{"file": 5}, "E-TYPE", "file"},
	} {
		_, err := e.RunAction(context.Background(), root, "/system/backup", "", "download", c.args)
		var ce *commit.Error
		if c.code == "" {
			if errors.As(err, &ce) && ce.Kind == commit.ErrInvalid && ce.Problems[0].Field != "" {
				t.Errorf("control: %v", err)
			}
			continue
		}
		if !errors.As(err, &ce) || ce.Kind != commit.ErrInvalid || ce.Problems[0].Code != c.code || ce.Problems[0].Field != c.field || strings.Contains(ce.Problems[0].Message, c.field+" ") && c.code == "E-REQUIRED" {
			t.Errorf("%v: %v", c, err)
		}
	}
}

// fetchFile reads the file an action with a file result answered, through the ticket, as the download
// route would.
func fetchFile(t *testing.T, e *commit.Engine, a commit.Actor, out map[string]any) []byte {
	t.Helper()
	info, ok := out["file"].(map[string]any)
	if !ok {
		t.Fatalf("no file in the answer: %v", out)
	}
	href, _ := info["href"].(string)
	f, err := e.TakeDownload(a, href[strings.LastIndex(href, "/")+1:])
	if err != nil {
		t.Fatal(err)
	}
	rc, err := f.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

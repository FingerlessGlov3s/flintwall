package commit

import (
	"slices"
	"testing"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/schema/all"
	"flintwall.org/flintwall/internal/schema/system"
)

// Which update actions need the update permission (A-138): everything but the two that change
// nothing on the box, which the declarations say (A-3472). A boot environment's actions all do, and
// undoing one needs rollback too.
func TestUpdateActionNeedsPermission(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	// need says what a user holding only the listed permissions would be refused: the declaration's
	// permission and each of its Also entries that asks for something on these arguments.
	need := func(path, name string, args map[string]any) (perms []string) {
		o := reg.Object(path)
		for _, a := range o.Actions {
			if a.Name != name {
				continue
			}
			perms = append(perms, a.NeedsOf())
			for _, n := range a.Also {
				if n.When == "" || needAsked(a, n, args) {
					perms = append(perms, n.Perm)
				}
			}
			return perms
		}
		t.Fatalf("%s has no action %s", path, name)
		return nil
	}
	for _, c := range []struct {
		path, name string
		want       []string
		args       map[string]any
	}{
		{system.UpdatePath, "check", []string{"read"}, nil},
		{system.UpdatePath, "verify", []string{"read"}, nil},
		{system.UpdatePath, "verify", []string{"read"}, map[string]any{"file": "r.fwi"}},
		{system.UpdatePath, "verify", []string{"read"}, map[string]any{"deep": false}},
		{system.UpdatePath, "verify", []string{"read"}, map[string]any{"deep": "no"}},
		{system.UpdatePath, "verify", []string{"read", "update"}, map[string]any{"deep": true}},
		{system.UpdatePath, "verify", []string{"read", "update"}, map[string]any{"deep": "yes"}},
		{system.UpdatePath, "verify", []string{"read", "update"}, map[string]any{"deep": "maybe", "file": "r.fwi"}},
		{system.UpdatePath, "trust-key", []string{"update"}, nil},
		{system.UpdatePath, "distrust-key", []string{"update"}, nil},
		{system.UpdatePath, "install", []string{"update"}, nil},
		{system.UpdatePath, "keep", []string{"update"}, nil},
		{system.UpdateBEPath, "activate", []string{"update", "rollback"}, nil},
		{system.UpdateBEPath, "remove", []string{"update", "rollback"}, nil},
		{system.UpdateBEPath, "pin", []string{"update"}, nil},
	} {
		if got := need(c.path, c.name, c.args); !slices.Equal(got, c.want) {
			t.Errorf("%s %s %v: needs %v, want %v", c.path, c.name, c.args, got, c.want)
		}
	}
	// Control: every other action of the update objects needs update, so an action added later is
	// gated until someone says it need not be.
	for _, path := range []string{system.UpdatePath, system.UpdateBEPath} {
		for _, a := range reg.Object(path).Actions {
			if a.Name == "check" || a.Name == "verify" {
				continue
			}
			if a.NeedsOf() != "update" {
				t.Errorf("%s %s needs %s, not update", path, a.Name, a.NeedsOf())
			}
		}
	}
}

// The built-in full group holds update, and read does not. An administrator (root) holds it too.
func TestUpdatePermissionIsHeldByFullAlone(t *testing.T) {
	if g, _ := auth.Builtin("full"); !g.Perms[auth.PermUpdate] {
		t.Error("full has no update permission")
	}
	if g, _ := auth.Builtin("read"); g.Perms[auth.PermUpdate] {
		t.Error("read has the update permission")
	}
	if !AllPerms()[PermUpdate] || string(PermUpdate) != auth.PermUpdate {
		t.Error("an administrator has no update permission, or the two packages name it differently")
	}
}

package commit_test

import (
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// A personal object is a person's, so an actor that is an addon's is refused its write and
// its action, at the engine as well as at the route gate. The control is a person's own write.
func TestAnAddonCantUsePersonalObjects(t *testing.T) {
	b := testbox.New(t)
	addon := commit.Actor{User: "addon:demo", Via: "addon", Owner: "demo", Perms: commit.AllPerms()}
	if _, err := b.Engine.SetPersonal(addon, system.PreferencesPath, map[string]any{"theme": "dark"}); err == nil {
		t.Error("an addon wrote a person's preferences")
	}
	if _, err := b.Engine.RunAction(bg, addon, system.PreferencesPath, "", "clear-history", nil); err == nil {
		t.Error("an addon ran a personal action")
	}
	if _, err := b.Engine.SetPersonal(testbox.Admin("alice"), system.PreferencesPath, map[string]any{"theme": "dark"}); err != nil {
		t.Errorf("the control, a person's own write: %v", err)
	}
	if _, err := b.Engine.RunAction(bg, testbox.Admin("alice"), system.PreferencesPath, "", "clear-history", nil); err != nil {
		t.Errorf("the control, a person's own action: %v", err)
	}
}

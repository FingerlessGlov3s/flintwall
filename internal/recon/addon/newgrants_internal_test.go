package addon

import (
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// The install, upgrade and revert check (A-3936) asks the engine about the version's own objects, under the
// addon's owner name, and refuses with E-PERM naming what the engine names. Control: nothing named, nothing
// refused; no engine (a test daemon), nothing refused.
func TestNewGrantsRefusal(t *testing.T) {
	m, err := manifest.Parse([]byte(`{"name":"demo","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"A test addon",
"processes":[{"name":"main","binary":"bin/x86_64/demo"}],
"objects":[{"path":"","kind":"singleton","title":"Demo","help":"Demo.","fields":[{"name":"x","type":"string","help":"X."}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	var asked string
	var paths []string
	env := &recon.ActionEnv{NewGrants: func(owner string, objs []*schema.Object) []string {
		asked = owner
		for _, o := range objs {
			paths = append(paths, o.Path)
		}
		return []string{"/addon/demo/x y claims /test/tunnel tun1"}
	}}
	err = newGrantsRefusal(env, m, "upgrade")
	if err == nil || !strings.Contains(err.Error(), "/test/tunnel tun1") {
		t.Errorf("refusal: %v", err)
	}
	var re *recon.StateError
	if !errors.As(err, &re) || re.Code != "E-PERM" {
		t.Errorf("the refusal's code: %#v", err)
	}
	if asked != "addon:demo" || len(paths) != 1 || paths[0] != "/addon/demo" {
		t.Errorf("asked for %q with %v", asked, paths)
	}
	env.NewGrants = func(string, []*schema.Object) []string { return nil }
	if err := newGrantsRefusal(env, m, "upgrade"); err != nil {
		t.Errorf("control: nothing named: %v", err)
	}
	if err := newGrantsRefusal(&recon.ActionEnv{}, m, "revert"); err != nil {
		t.Errorf("control: no engine: %v", err)
	}
}

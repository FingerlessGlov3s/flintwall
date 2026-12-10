package all

import (
	"encoding/json"
	"testing"

	"flintwall.org/flintwall/internal/schema"
)

// /rest/schema says which action arguments are secret text, for the CLI and the web UI to ask for with no
// echo. Read from the encoded document, as a client reads it. Controls: an argument beside a marked one
// is not marked, and a stored secret field is not an action argument.
func TestPublishedSchemaMarksSecretTextArgs(t *testing.T) {
	reg, err := Registry()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := schema.Encode(map[string]any{"schema-version": schema.Version, "objects": reg.Meta()})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Objects []struct {
			Path    string `json:"path"`
			Actions []struct {
				Name string `json:"name"`
				Args []struct {
					Name       string `json:"name"`
					SecretText bool   `json:"secret-text"`
				} `json:"args"`
			} `json:"actions"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, o := range doc.Objects {
		for _, a := range o.Actions {
			for _, x := range a.Args {
				got[o.Path+" "+a.Name+" "+x.Name] = x.SecretText
			}
		}
	}
	for _, id := range []string{"/system/user set-password password", "/system/master-key recover recovery-key", "/system/backup restore-preview passphrase", "/system/certificate import private-key", "/tool/wol run password"} {
		if v, ok := got[id]; !ok || !v {
			t.Errorf("%s is not published as secret-text", id)
		}
	}
	for _, id := range []string{"/system/backup restore-preview file", "/system/update trust-key key"} {
		if v, ok := got[id]; !ok || v {
			t.Errorf("%s is missing or wrongly marked (%v)", id, v)
		}
	}
}

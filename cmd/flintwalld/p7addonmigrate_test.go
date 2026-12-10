package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
)

const probeAddonRecord = `{"name":"probe","publisher":"flintwall","version":"1.0.0","uid":60001,"manifest":{"name":"probe","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/probe"}],
"objects":[{"path":"","kind":"singleton","title":"Probe","help":"The probe.","fields":[{"name":"note","type":"string","help":"A note."}]}]}}`

// The update's check reads a config that holds an installed addon's row, as the daemon's
// own start does. An object no installed addon declares is still refused (the control).
func TestMigrateKnowsInstalledAddonObjects(t *testing.T) {
	root := t.TempDir()
	snap := `{"schema-version":1,"objects":{"/system/identity":[{"id":"singleton","fields":{"name":"fw1"}}],"/addon/probe":[{"id":"singleton","fields":{"note":"hi"}}]}}`
	commitSnapshot(t, root, snap)

	// No addon installed: the row is unknown (control).
	var out bytes.Buffer
	if code := migrateMain([]string{"--root", root}, &out); code != 1 || !strings.Contains(out.String(), "/addon/probe") {
		t.Fatalf("without the addon: %d %s", code, out.String())
	}

	dir := filepath.Join(root, "addon")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "probe.json"), []byte(probeAddonRecord), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 0 {
		t.Fatalf("with the addon installed: %d %s", code, out.String())
	}

	// An object the installed addon does not declare is still refused.
	commitSnapshot(t, root, `{"schema-version":1,"objects":{"/system/identity":[{"id":"singleton","fields":{"name":"fw1"}}],"/addon/probe/other":[{"id":"r1"}]}}`)
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 1 || !strings.Contains(out.String(), "/addon/probe/other") {
		t.Errorf("an undeclared object: %d %s", code, out.String())
	}
}

// A record that does not parse is set aside, and the config rows of that addon are carried:
// the update's check and the daemon's registry read a config that holds them. Controls: a good addon's
// rows are read as typed objects, a row of another path is still unknown, and with no carry (the
// record removed from the store) the same rows are refused.
func TestARecordThatDoesNotParseIsSetAsideAndItsRowsCarried(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "addon")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "probe.json"), []byte(probeAddonRecord), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "broken.json"), []byte(`{"name":"broken","manifest":`), 0o600); err != nil {
		t.Fatal(err)
	}
	ident := `"/system/identity":[{"id":"singleton","fields":{"name":"fw1"}}]`
	commitSnapshot(t, root, `{"schema-version":1,"objects":{`+ident+`,"/addon/probe":[{"id":"singleton","fields":{"note":"hi"}}],"/addon/broken":[{"id":"singleton","fields":{"x":"y"}}],"/addon/broken/sub":[{"id":"01J00000000000000000000001","fields":{"n":3}}]}}`)
	var out bytes.Buffer
	if code := migrateMain([]string{"--root", root}, &out); code != 0 {
		t.Fatalf("with the broken record set aside: %d %s", code, out.String())
	}

	// The daemon's registry carries the paths, and names the addon set aside.
	h, err := host.Open(dir, nil, host.Datasets{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registryOf(h)
	if err != nil {
		t.Fatal(err)
	}
	if !reg.Carried("/addon/broken") || !reg.Carried("/addon/broken/sub") || reg.Carried("/addon/probe") || reg.Carried("/addon/brokenish") {
		t.Errorf("carried: broken %v sub %v probe %v brokenish %v", reg.Carried("/addon/broken"), reg.Carried("/addon/broken/sub"), reg.Carried("/addon/probe"), reg.Carried("/addon/brokenish"))
	}
	if reg.Object("/addon/probe") == nil {
		t.Error("the good addon's object is not in the registry")
	}
	if u := h.Unreadable(); len(u) != 1 || u[0].Name != "broken" {
		t.Errorf("unreadable: %+v", u)
	}

	// Control: a row of a path under neither is still refused.
	commitSnapshot(t, root, `{"schema-version":1,"objects":{`+ident+`,"/addon/nobody":[{"id":"singleton","fields":{"x":"y"}}]}}`)
	out.Reset()
	if code := migrateMain([]string{"--root", root}, &out); code != 1 || !strings.Contains(out.String(), "/addon/nobody") {
		t.Errorf("a row of no addon: %d %s", code, out.String())
	}
}

// An addon whose objects build but are refused by the registry (a field refers to a path that
// is not there) is set aside alone: the good addon's objects stay, and the refused one's paths are carried.
func TestAnAddonWhoseObjectsTheRegistryRefusesIsSetAside(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "addon")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	refused := strings.NewReplacer(`"name":"probe"`, `"name":"refuses"`, `"type":"string"`, `"type":"ref","ref":"/no/such/path"`).Replace(probeAddonRecord)
	for name, body := range map[string]string{"probe": probeAddonRecord, "refuses": refused} {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	h, err := host.Open(dir, nil, host.Datasets{}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registryOf(h)
	if err != nil {
		t.Fatalf("the registry: %v", err)
	}
	if reg.Object("/addon/probe") == nil || reg.Object("/addon/refuses") != nil || !reg.Carried("/addon/refuses") {
		t.Errorf("probe %v refuses %v carried %v", reg.Object("/addon/probe") != nil, reg.Object("/addon/refuses") != nil, reg.Carried("/addon/refuses"))
	}
	if u := h.Unreadable(); len(u) != 1 || u[0].Name != "refuses" {
		t.Errorf("unreadable: %+v", u)
	} else if !strings.Contains(u[0].Why, "refused") {
		t.Errorf("it was set aside before the registry saw it: %q", u[0].Why)
	}
}

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const goodRecord = `{"name":"good","publisher":"flintwall","version":"1.0.0","uid":60001,"manifest":{"name":"good","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/good"}],
"objects":[{"path":"","kind":"singleton","title":"Good","help":"Good.","fields":[{"name":"note","type":"string","help":"A note."}]}]}}`

// A record that is not JSON, one whose manifest does not parse, one whose objects cannot be
// built and one that names another addon are each set aside with their reason; the core opens, and the
// good record next to them is installed. Control: with only the good one nothing is set aside.
func TestAnUnreadableRecordIsSetAsideNotFatal(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name+".json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("good", goodRecord)
	open := func() *Host {
		h, err := Open(dir, nil, Datasets{}, time.Now)
		if err != nil {
			t.Fatalf("the store did not open: %v", err)
		}
		return h
	}
	h := open()
	if len(h.Unreadable()) != 0 || len(h.Installed()) != 1 {
		t.Fatalf("control: %+v %d", h.Unreadable(), len(h.Installed()))
	}
	write("garbage", `{"name": "garb`)
	write("nomanifest", `{"name":"nomanifest","manifest":{"name":42}}`)
	write("misnamed", strings.Replace(goodRecord, `"name":"good","publisher"`, `"name":"other","publisher"`, 1))
	write("badobjects", strings.NewReplacer(`"name":"good"`, `"name":"badobjects"`, `"type":"string"`, `"type":"no-such-type"`).Replace(goodRecord))
	h = open()
	if _, err := h.Objects(); err != nil {
		t.Fatalf("objects: %v", err)
	}
	got := map[string]string{}
	for _, u := range h.Unreadable() {
		got[u.Name] = u.Why
	}
	for _, n := range []string{"garbage", "nomanifest", "misnamed", "badobjects"} {
		if got[n] == "" {
			t.Errorf("%s is not set aside: %v", n, got)
		}
	}
	if len(got) != 4 {
		t.Errorf("set aside: %v", got)
	}
	if inst := h.Installed(); len(inst) != 1 || inst[0].Name != "good" {
		t.Errorf("installed: %+v", inst)
	}
	// The record files are left as they are.
	if b, _ := os.ReadFile(filepath.Join(dir, "garbage.json")); string(b) != `{"name": "garb` {
		t.Errorf("the set-aside record was changed: %q", b)
	}
}

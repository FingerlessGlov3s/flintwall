package commit_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
)

// A-2936: a managed record this version can't read (a field its object no longer has, a
// value its type no longer takes, as after an update that drops or narrows a field) is set aside at
// the start, not a start that fails: kept on disk as it was, audited, and alarmed. The control is
// the readable record beside them, which still applies, and the routes, which were in the kernel
// before and are gone with their records after. The update's migrate check names the same records.
func TestAnUnreadableManagedRecordIsSetAside(t *testing.T) {
	b, _, _ := grantBox(t, F{"publish-routes": true})
	vpn := owner("vpn")
	if _, err := b.Engine.ManagedWrite(bg, vpn, fake.Tunnel.Path, "tun0", F{"address": "2001:db8::5/64"}); err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, dst := range []string{"198.51.100.0/24", "2001:db8:9::/48"} {
		res, err := b.Engine.ManagedPublish(bg, vpn, fake.Route.Path, F{"dst": dst, "via": "tun0"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.ID)
	}

	// What a later version would find: one route's record with a field it doesn't have, the
	// other's with a value its type refuses.
	file := filepath.Join(b.Dir, "managed", "state.json")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc["records"].([]any) {
		rec := r.(map[string]any)
		fields := rec["fields"].(map[string]any)
		switch rec["id"] {
		case ids[0]:
			fields["no-such-field"] = "x"
		case ids[1]:
			fields["dst"] = "2001:db8:9::/200"
		}
	}
	data, _ = json.Marshal(doc)
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}

	found, err := commit.UnreadableManaged(b.Registry, b.Dir)
	if err != nil || len(found) != 2 {
		t.Fatalf("the migrate check: %q %v, want both routes", found, err)
	}
	for i, id := range ids {
		if !strings.Contains(found[0]+found[1], id) {
			t.Errorf("the migrate check doesn't name route %d (%s): %q", i, id, found)
		}
	}

	if err := b.Engine.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := b.TryStart(); err != nil {
		t.Fatalf("the core didn't start: %v", err)
	}
	if tunnelAddress(t, b) != "2001:db8::5/64" {
		t.Errorf("control: the readable record isn't applied: %q", tunnelAddress(t, b))
	}
	for _, k := range []string{"route/198.51.100.0/24", "route/2001:db8:9::/48"} {
		if _, ok := b.Kernel.Object(k); ok {
			t.Errorf("%s is still in the kernel with its record set aside", k)
		}
	}
	if !b.HasAudit("managed.unreadable") {
		t.Error("not audited")
	}
	alarmed := false
	for _, a := range b.Engine.Alarms() {
		if a.Kind == "managed" && strings.Contains(a.Detail, ids[0]) && strings.Contains(a.Detail, ids[1]) {
			alarmed = true
		}
	}
	if !alarmed {
		t.Errorf("no alarm naming both records: %+v", b.Engine.Alarms())
	}
	kept, err := os.ReadFile(filepath.Join(b.Dir, "managed", "unreadable.json"))
	if err != nil || !strings.Contains(string(kept), ids[0]) || !strings.Contains(string(kept), "no-such-field") {
		t.Errorf("not kept as it was: %v %s", err, kept)
	}

	// A second start finds them again, and keeps one copy of each.
	b.Restart()
	kept, _ = os.ReadFile(filepath.Join(b.Dir, "managed", "unreadable.json"))
	if n := strings.Count(string(kept), ids[0]); n != 1 {
		t.Errorf("after a second start, %d copies of the record", n)
	}
}

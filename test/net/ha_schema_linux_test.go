//go:build linux

package nettest

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// T-HA-8's namespace half (E-HA-52, A-1398), once with the sync link on IPv4 and once on IPv6: two real daemons of a pair built with -tags schematest, one
// reading schema 2 and one schema 1, as the two boxes of a pair are while the second is being updated.
//
//	A (schema 2, the primary) commits: B (schema 1) refuses it before decoding, says E-HA-52 in its
//	sync-blocked and in the sender's view, and applies nothing; resync-config on B gives the same error.
//	B then runs schema 2 (the update installed): resync-config brings it back, and it has the commit.
//	The other way round is TestHASchemaNewerBoxTakesOlderTree.
//
// Controls: before A's commit, both are in sync, and the commit that B refuses is one B takes at once
// when B reads the same schema.
func TestHASchemaOlderBoxRefusesNewerTree(t *testing.T) {
	for _, fam := range []struct {
		name  string
		sync6 bool
	}{{"ipv4", false}, {"ipv6", true}} {
		t.Run(fam.name, func(t *testing.T) { schemaOlderRefuses(t, fam.sync6) })
	}
}

// schemaOlderRefuses runs it with the sync link on one family.
func schemaOlderRefuses(t *testing.T, sync6 bool) {
	bin := requireLab(t)
	st := filepath.Join(bin, "flintwalld-schematest")
	if _, err := os.Stat(st); err != nil {
		prereq(t, "no flintwalld-schematest in FLINTWALL_BIN: test/lab/run-net-tests.sh builds it with -tags schematest")
	}
	p := newSchemaPair(t, bin, st, "2", "1", sync6) // A, B

	zoneOn := func(b *Box, name string) bool {
		for _, r := range b.Rows("/rest/firewall/zone") {
			if r["name"] == name {
				return true
			}
		}
		return false
	}
	blockedOn := func(b *Box) string {
		s, _ := b.Status("/system/ha/status", "")["sync-blocked"].(string)
		return s
	}
	if blocked := blockedOn(p.b); blocked != "" {
		t.Fatalf("control: B is blocked before anything was committed: %s", blocked)
	}

	x := p.a.Begin()
	x.Add("/firewall/zone", obj{"name": "SCHEMA", "interfaces": []string{"dmz0"}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the commit on A: %s\n%s", r.Status, r.raw)
	}
	eventually(t, 30*time.Second, "B says it is blocked", func() bool { return strings.Contains(blockedOn(p.b), "E-HA-52") })
	if zoneOn(p.b, "SCHEMA") {
		t.Errorf("B (schema 1) applied a tree stamped schema 2")
	}
	if !zoneOn(p.a, "SCHEMA") {
		t.Errorf("control: A has its own commit")
	}
	eventually(t, 30*time.Second, "A sees that B is blocked", func() bool {
		return strings.Contains(blockedOn(p.a), "E-HA-52")
	})
	code, out := p.b.runAction("/rest/system/ha/action/resync-config", obj{})
	if code == 200 || !strings.Contains(strings.ToLower(fmt.Sprint(out)), "e-ha-52") {
		t.Errorf("resync-config on B while the primary's schema is newer: %d %v", code, out)
	}
	if zoneOn(p.b, "SCHEMA") {
		t.Errorf("resync-config applied a newer tree")
	}

	// B is updated: it now reads schema 2.
	p.b.Stop()
	for i, e := range p.b.Env {
		if strings.HasPrefix(e, "FLINTWALL_SCHEMA_VERSION=") {
			p.b.Env[i] = "FLINTWALL_SCHEMA_VERSION=2"
		}
	}
	p.b.Start()
	eventually(t, 60*time.Second, "B has the commit after it reads schema 2", func() bool {
		p.b.runAction("/rest/system/ha/action/resync-config", obj{})
		return zoneOn(p.b, "SCHEMA") && blockedOn(p.b) == ""
	})

}

// newSchemaPair makes a pair whose boxes run the schematest daemon, A reading schema a and B schema b.
func newSchemaPair(t *testing.T, bin, st, a, b string, sync6 bool) *haPair {
	t.Helper()
	// A directory like FLINTWALL_BIN with the schematest daemon as flintwalld.
	dir := t.TempDir()
	entries, _ := os.ReadDir(bin)
	for _, e := range entries {
		if e.Name() == "flintwalld" {
			continue
		}
		os.Symlink(filepath.Join(bin, e.Name()), filepath.Join(dir, e.Name()))
	}
	os.Symlink(st, filepath.Join(dir, "flintwalld"))
	schemaOf := []string{a, b}
	haPairHook = func(i int, box *Box) {
		box.bin = dir
		box.Env = append(box.Env, "FLINTWALL_SCHEMA_VERSION="+schemaOf[i])
	}
	t.Cleanup(func() { haPairHook = nil })
	return newHAPairOn(t, nil, sync6)
}

// The reverse of the test above, on a pair of its own: A reads schema 1 from its first start (an older
// primary whose tree is schema 1, which a box cannot be downgraded into), B reads schema 2. B takes the
// older tree, migrated forward, and is not blocked. Control: A has its own commit.
func TestHASchemaNewerBoxTakesOlderTree(t *testing.T) {
	for _, fam := range []struct {
		name  string
		sync6 bool
	}{{"ipv4", false}, {"ipv6", true}} {
		t.Run(fam.name, func(t *testing.T) { schemaNewerTakes(t, fam.sync6) })
	}
}

// schemaNewerTakes runs it with the sync link on one family.
func schemaNewerTakes(t *testing.T, sync6 bool) {
	bin := requireLab(t)
	st := filepath.Join(bin, "flintwalld-schematest")
	if _, err := os.Stat(st); err != nil {
		prereq(t, "no flintwalld-schematest in FLINTWALL_BIN: test/lab/run-net-tests.sh builds it with -tags schematest")
	}
	p := newSchemaPair(t, bin, st, "1", "2", sync6)
	x := p.a.Begin()
	x.Add("/firewall/zone", obj{"name": "OLDER", "interfaces": []string{"dmz1"}})
	if r := x.commitAcked(); r.Status != "applied" {
		t.Fatalf("the commit on A at schema 1: %s\n%s", r.Status, r.raw)
	}
	has := func(b *Box) bool {
		for _, r := range b.Rows("/rest/firewall/zone") {
			if r["name"] == "OLDER" {
				return true
			}
		}
		return false
	}
	if !has(p.a) {
		t.Errorf("control: A has its own commit")
	}
	eventually(t, 30*time.Second, "B (schema 2) takes the older tree", func() bool { return has(p.b) })
	if b, _ := p.b.Status("/system/ha/status", "")["sync-blocked"].(string); b != "" {
		t.Errorf("an older tree blocked a newer box: %s", b)
	}
}

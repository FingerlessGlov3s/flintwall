package commit_test

import (
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
	"flintwall.org/flintwall/internal/testbox"
)

// An addon whose row grants it a tunnel's address and peer-key, with secrets: the shape of
// vpn-manager's claim on a WireGuard tunnel's private-key.
const keyManifest = `{"name":"keys","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/keys"}],
"capabilities":{"claims":[{"path":"/test/tunnel","fields":["address","peer-key"]}],"secrets":true},
"objects":[{"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Managed tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"interface","type":"ref","ref":"/test/tunnel","required":true,"help":"The tunnel."}],
 "grants":[{"from":"interface","fields":["address","peer-key"]}]}]}`

var keysAddon = commit.Actor{User: "addon:keys", Via: "addon", Owner: "addon:keys", Perms: map[commit.Perm]bool{commit.PermRead: true}}

func keyBox(t *testing.T, release string) (*testbox.Box, commit.Actor, map[string]string) {
	t.Helper()
	m, err := manifest.Parse([]byte(keyManifest))
	if err != nil {
		t.Fatal(err)
	}
	objs, err := m.SchemaObjects()
	if err != nil {
		t.Fatal(err)
	}
	b := testbox.NewWith(t, testbox.With{Objects: append([]*schema.Object{&system.Addon}, objs...)})
	a := b.Session("alice")
	ids := b.Base(a)
	c := b.Candidate(a)
	ids["tun1"] = b.Add(a, c, fake.Tunnel.Path, F{"name": "tun1", "parent": "wan0", "peer-key": "not-a-real-operator-key"})
	ids["addon"] = b.Add(a, c, system.AddonPath, F{"name": "keys", "disabled": false, "on-release": release})
	ids["grant"] = b.Add(a, c, "/addon/keys/tunnel", F{"name": "t0", "interface": "tun0"})
	b.MustApply(a, c)
	return b, a, ids
}

func runningRef(t *testing.T, b *testbox.Box, path, id, field string) string {
	t.Helper()
	_, cfg := b.Engine.Running()
	r, ok := cfg.Row(path, id)
	if !ok || r.Get(field).Str() == "" {
		t.Fatalf("%s %s has no %s", path, id, field)
	}
	return r.Get(field).Str()
}

// S-1 (A-793): an addon with a claim on one secret field can't point it at another secret and read
// that back, nor read a reference that reached its record any other way. Its own value, written
// plain, is its to read: the positive control, as vpn-manager and the private VPN addon rely on.
func TestAddonCantReadASecretByReference(t *testing.T) {
	b, _, ids := keyBox(t, "clear")
	stolen := runningRef(t, b, fake.Tunnel.Path, ids["tun1"], "peer-key")

	// The control first: a value it writes is its to read, by the row's id.
	if _, err := b.Engine.ManagedWrite(bg, keysAddon, fake.Tunnel.Path, "tun0", F{"peer-key": "not-a-real-addon-key"}); err != nil {
		t.Fatalf("the control, a plain value: %v", err)
	}
	if v, err := b.Engine.AddonSecret("addon:keys", fake.Tunnel.Path, ids["tun0"], "peer-key"); err != nil || string(v) != "not-a-real-addon-key" {
		t.Fatalf("the control, its own key: %q %v", v, err)
	}
	_, cfg := b.Engine.Running()
	er, _ := b.Engine.EffectiveView(cfg).Row(fake.Tunnel.Path, ids["tun0"])
	own := er.Get("peer-key").Str()
	if own == "" || own == stolen {
		t.Fatal("no managed record of the addon's key")
	}
	// Its own reference sent back is no change, and still its to read.
	if _, err := b.Engine.ManagedWrite(bg, keysAddon, fake.Tunnel.Path, "tun0", F{"peer-key": map[string]any{"secret-ref": own}, "address": "2001:db8::5/64"}); err != nil {
		t.Fatalf("its own reference sent back: %v", err)
	}
	if v, err := b.Engine.AddonSecret("addon:keys", fake.Tunnel.Path, ids["tun0"], "peer-key"); err != nil || string(v) != "not-a-real-addon-key" {
		t.Fatalf("its own key after the same reference: %q %v", v, err)
	}

	// The attack: the operator's reference on tun1, written into its granted tun0.
	_, err := b.Engine.ManagedWrite(bg, keysAddon, fake.Tunnel.Path, "tun0", F{"peer-key": map[string]any{"secret-ref": stolen}})
	if kind(err) != commit.ErrInvalid || !strings.Contains(err.Error(), "not a reference") {
		t.Fatalf("an addon wrote another secret's reference into its field: %v", err)
	}
	if v, err := b.Engine.AddonSecret("addon:keys", fake.Tunnel.Path, ids["tun0"], "peer-key"); err != nil || string(v) != "not-a-real-addon-key" {
		t.Fatalf("after the refused write, its key: %q %v", v, err)
	}

	// However the reference reaches its record, it reads as nothing.
	commit.SmuggleManagedRef(b.Engine, "addon:keys", fake.Tunnel.Path, ids["tun0"], "peer-key", stolen)
	if v, err := b.Engine.AddonSecret("addon:keys", fake.Tunnel.Path, ids["tun0"], "peer-key"); err == nil {
		t.Fatalf("a reference it wasn't issued gave the addon the operator's key: %q", v)
	}
	// An operator, who may point a field at a stored secret, still can.
	a := b.Session("bob")
	c := b.Candidate(a)
	tun2 := b.Add(a, c, fake.Tunnel.Path, F{"name": "tun2", "parent": "wan0", "peer-key": map[string]any{"secret-ref": stolen}})
	b.MustApply(a, c)
	if got := runningRef(t, b, fake.Tunnel.Path, tun2, "peer-key"); got != stolen {
		t.Fatalf("the operator's reference: %q", got)
	}
}

// S-10: a value held frozen under on-release=keep, the addon disabled, isn't served to it, as its
// claim no longer stands; while the claim stands, the same value is (the control). The value itself
// stays, as keep says.
func TestAddonSecretNeedsItsClaim(t *testing.T) {
	b, a, ids := keyBox(t, "keep")
	if _, err := b.Engine.ManagedWrite(bg, keysAddon, fake.Tunnel.Path, "tun0", F{"peer-key": "not-a-real-addon-key"}); err != nil {
		t.Fatal(err)
	}
	if v, err := b.Engine.AddonSecret("addon:keys", fake.Tunnel.Path, ids["tun0"], "peer-key"); err != nil || string(v) != "not-a-real-addon-key" {
		t.Fatalf("the control, with its claim: %q %v", v, err)
	}
	c := b.Candidate(a)
	b.Set(a, c, system.AddonPath, ids["addon"], F{"disabled": true})
	b.MustApply(a, c)
	_, cfg := b.Engine.Running()
	if er, _ := b.Engine.EffectiveView(cfg).Row(fake.Tunnel.Path, ids["tun0"]); er.Get("peer-key").IsZero() {
		t.Fatal("keep didn't hold the value")
	}
	if v, err := b.Engine.AddonSecret("addon:keys", fake.Tunnel.Path, ids["tun0"], "peer-key"); err == nil {
		t.Fatalf("a value held frozen was served: %q", v)
	}
}

// narrow is an operator whose group reads /test/route and the audit log only: the shape of an
// operator group with narrow path rules, or an addon's read scopes, at the engine (A-794).
func narrow(also ...string) commit.Actor {
	prefixes := append([]string{"/test/route"}, also...)
	return commit.Actor{User: "narrow", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermSecrets: true},
		Allow: func(path, verb string) bool {
			if verb != "read" {
				return false
			}
			for _, p := range prefixes {
				if path == p || strings.HasPrefix(path, p+"/") {
					return true
				}
			}
			return false
		}}
}

// S-2 at the engine, for any actor with path rules: export, history, a revision's diff, the audit
// log and a read-only action hold to what it may read. An administrator, whom no path rule limits,
// sees the whole as before: the control, and the default unchanged.
func TestReadScopesHoldBeyondObjects(t *testing.T) {
	b, a, ids := keyBox(t, "clear")
	stolen := runningRef(t, b, fake.Tunnel.Path, ids["tun1"], "peer-key")
	admin := testbox.Admin("root")
	n := narrow()
	head := b.Engine.StatusNow().Head

	out, err := b.Engine.Export(n, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), stolen) || strings.Contains(string(out), fake.Tunnel.Path) || !strings.Contains(string(out), fake.Route.Path) {
		t.Errorf("a narrow export:\n%s", out)
	}
	if out, err := b.Engine.Export(admin, ""); err != nil || !strings.Contains(string(out), stolen) {
		t.Errorf("the control, an administrator's export: %v", err)
	}
	if _, err := b.Engine.Export(n, "a-long-enough-passphrase"); kind(err) != commit.ErrForbidden {
		t.Errorf("an export with secrets by an actor who can't read everything: %v", err)
	}

	h, err := b.Engine.HistoryAtFor(n, head)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range h.Diff {
		if d.Path != fake.Route.Path {
			t.Errorf("revision %d's diff gave a narrow actor %s", head, d.Path)
		}
	}
	if h, _ := b.Engine.HistoryAtFor(admin, head); len(h.Diff) == 0 {
		t.Error("the control: an administrator's view of the revision has no diff")
	}
	d, err := b.Engine.HistoryDiffFor(n, 0, head)
	if err != nil {
		t.Fatal(err)
	}
	full, _ := b.Engine.HistoryDiffFor(admin, 0, head)
	if len(d) == 0 || len(d) >= len(full) {
		t.Errorf("a narrow diff has %d rows of %d", len(d), len(full))
	}
	for _, r := range d {
		if r.Path != fake.Route.Path {
			t.Errorf("the diff gave a narrow actor %s", r.Path)
		}
	}
	if cd, err := b.Engine.DiffFrom(n, "", 0); err != nil || slices.ContainsFunc(cd.Rows, func(r schema.RowDiff) bool { return r.Path != fake.Route.Path }) {
		t.Errorf("diff from 0 for a narrow actor: %v", err)
	}

	if _, err := b.Engine.AuditEntries(n, 0, 0); kind(err) != commit.ErrForbidden {
		t.Errorf("the audit log, for an actor who can't read it: %v", err)
	}
	entries, err := b.Engine.AuditEntries(narrow("/system/logging"), 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	all, _ := b.Engine.AuditEntries(admin, 0, 0)
	seenRoute := false
	for _, en := range entries {
		if en.Path != "" && en.Path != fake.Route.Path && !strings.HasPrefix(en.Path, "/system/logging") {
			t.Errorf("the audit log gave a narrow reader an entry on %s", en.Path)
		}
		if strings.Contains(en.New+en.Old+en.Detail, stolen) {
			t.Error("the audit log gave a narrow reader the operator's reference")
		}
		seenRoute = seenRoute || en.Path == fake.Route.Path
	}
	if !seenRoute || !slices.ContainsFunc(all, func(en store.AuditEntry) bool { return strings.Contains(en.New, stolen) }) {
		t.Error("the control: the route's entries for the narrow reader, the key's reference for the administrator")
	}

	if _, err := b.Engine.RunAction(bg, n, fake.Tunnel.Path, "tun0", "status", nil); kind(err) != commit.ErrForbidden {
		t.Errorf("a read-only action outside the actor's paths: %v", err)
	}
	if _, err := b.Engine.RunAction(bg, n, fake.Route.Path, "", "status", nil); kind(err) == commit.ErrForbidden {
		t.Errorf("the control, a read-only action in its paths: %v", err)
	}
	// One who may read the backup object, and not everything a backup holds.
	if _, _, err := b.Engine.MakeBackup(narrow("/system/backup"), "a-long-enough-passphrase", false); kind(err) != commit.ErrForbidden {
		t.Errorf("a backup, the whole config, by a narrow actor: %v", err)
	}
	if _, _, err := b.Engine.MakeBackup(admin, "a-long-enough-passphrase", false); err != nil {
		t.Errorf("the control, an administrator's backup: %v", err)
	}
	_ = a
}

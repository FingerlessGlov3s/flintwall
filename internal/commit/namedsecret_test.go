package commit_test

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// vault is a test object with a checked secret field, a plain one and a hashed one.
var vault = schema.Object{
	Path: "/test/vault", Title: "Vault", Kind: schema.Collection, Key: "name", Help: "A test object with secret fields.",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Matching(32, `^[a-z0-9]+$`, "lower-case letters and digits"), Required: true, Impact: schema.Live, Help: "Its name."},
		{Name: "key", Type: schema.SecretType{Check: func(p []byte) error {
			if len(p) != 44 {
				return errors.New("must be 44 characters")
			}
			return nil
		}}, Impact: schema.Live, Help: "A key of one length."},
		{Name: "token", Type: schema.SecretType{}, Impact: schema.Live, Help: "Any secret."},
	},
}

func vaultBox(t *testing.T) *testbox.Box {
	return testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&vault}})
}

func addSecret(t *testing.T, b *testbox.Box, name, value string, usable ...string) string {
	t.Helper()
	root := testbox.Admin("root")
	c := b.Candidate(root)
	id := b.Add(root, c, system.SecretPath, F{"name": name, "value": value, "usable-by": toAny(usable)})
	b.MustApply(root, c)
	return id
}

// effectiveRef is the value reference a subsystem reads for a row's field.
func effectiveRef(t *testing.T, b *testbox.Box, path, id, field string) string {
	t.Helper()
	_, cfg := b.Engine.Running()
	r, ok := b.Engine.EffectiveView(cfg).Row(path, id)
	if !ok {
		t.Fatalf("no row %s %s", path, id)
	}
	return r.Get(field).Str()
}

// A field that names a secret holds the name in the config and gets the secret's value at apply, and a
// rollback across a value change brings the old value back with it. Controls: the plain value is the
// same through both, and nothing outside the effective view holds a reference to it by name.
func TestNamedSecretResolvesAtApplyAndRollsBack(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	sid := addSecret(t, b, "db", "first-value-0001", "/test")
	c := b.Candidate(root)
	vid := b.Add(root, c, vault.Path, F{"name": "v1", "token": "secret-name:db"})
	rep1 := b.MustApply(root, c)
	if got := rowSecretRef(t, b, vault.Path, vid, "token"); got != "secret-name:db" {
		t.Fatalf("config holds %q, want the name", got)
	}
	ref1 := rowSecretRef(t, b, system.SecretPath, sid, "value")
	if got := effectiveRef(t, b, vault.Path, vid, "token"); got != ref1 {
		t.Fatalf("the apply reads %q, want the secret's %q", got, ref1)
	}
	plain := func(ref string) string {
		p, err := b.Engine.Secrets().Get(ref)
		if err != nil {
			t.Fatal(err)
		}
		return string(p)
	}
	if plain(effectiveRef(t, b, vault.Path, vid, "token")) != "first-value-0001" {
		t.Fatal("the resolved value is not the secret's")
	}
	// Change the value: every user of it follows, and the preview says which.
	c = b.Candidate(root)
	b.Set(root, c, system.SecretPath, "db", F{"value": "second-value-0002"})
	rep := b.Commit(root, c)
	noticed := false
	for _, p := range rep.Problems {
		if p.Code == "N-SECRET-1" && p.Path == vault.Path && p.ID == vid && p.Field == "token" && strings.Contains(p.Message, "db") {
			noticed = true
		}
	}
	if !noticed || rep.Status != commit.StatusApplied {
		t.Fatalf("the preview doesn't list the field the secret affects: %s %v", rep.Status, rep.Problems)
	}
	if plain(effectiveRef(t, b, vault.Path, vid, "token")) != "second-value-0002" {
		t.Fatal("the field didn't follow the secret's new value")
	}
	// Roll back: the matching old value returns with the old revision.
	if _, err := b.Engine.Rollback(context.Background(), root, rep1.Rev, "back", nil, false); err != nil {
		t.Fatal(err)
	}
	if got := plain(effectiveRef(t, b, vault.Path, vid, "token")); got != "first-value-0001" {
		t.Fatalf("after the rollback the field reads %q, want the old value", got)
	}
	// An unrelated change to a different field doesn't move it.
	c = b.Candidate(root)
	b.Add(root, c, vault.Path, F{"name": "v2", "token": "plain-value-9999"})
	b.MustApply(root, c)
	if plain(effectiveRef(t, b, vault.Path, vid, "token")) != "first-value-0001" {
		t.Error("an unrelated commit moved a field's value")
	}
}

// usable-by decides which fields may use a secret; a field outside it is refused with E-SECRET-3, and
// the control is the same secret on a field inside.
func TestNamedSecretUsableBy(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	addSecret(t, b, "tight", "tight-value-0001", "/container")
	addSecret(t, b, "wide", "wide-value-00001", "/test/vault")
	c := b.Candidate(root)
	_, _, err := b.Engine.Add(root, c, vault.Path, F{"name": "bad", "token": "secret-name:tight"}, commit.Placement{})
	if problemCode(err) != "E-SECRET-3" {
		t.Fatalf("a field outside usable-by: %v", err)
	}
	if err != nil && strings.Contains(err.Error(), "tight-value-0001") {
		t.Error("the refusal quotes the value")
	}
	b.Add(root, c, vault.Path, F{"name": "ok", "token": "secret-name:wide"})
	b.MustApply(root, c)
	// The API form too, and a missing secret.
	c = b.Candidate(root)
	b.Add(root, c, vault.Path, F{"name": "viaobj", "token": F{"secret-name": "wide"}})
	if _, _, err := b.Engine.Add(root, c, vault.Path, F{"name": "gone", "token": "secret-name:nothere"}, commit.Placement{}); problemCode(err) != "E-SECRET-2" {
		t.Errorf("a secret that isn't there: %v", err)
	}
	// An empty usable-by is refused: there is no default.
	c2 := b.Candidate(root)
	b.Add(root, c2, system.SecretPath, F{"name": "open", "value": "open-value-0001", "usable-by": []any{}})
	if rep := b.Commit(root, c2); !hasProblem(rep, "E-SECRET-3") && !hasProblem(rep, "E-REQUIRED") {
		t.Errorf("a secret with no usable-by: %s %v", rep.Status, rep.Problems)
	}
}

// E-SECRET-5: the value must pass the referring field's own check, and the refusal never quotes it.
// E-SECRET-6: a hashed field never takes a name.
func TestNamedSecretChecksAndHashedFields(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	short := "q7z9w"
	addSecret(t, b, "short", short, "/test/vault", "/system/user")
	good := base64.StdEncoding.EncodeToString(make([]byte, 33))
	addSecret(t, b, "good", good, "/test/vault")
	c := b.Candidate(root)
	_, _, err := b.Engine.Add(root, c, vault.Path, F{"name": "k1", "key": "secret-name:short"}, commit.Placement{})
	if problemCode(err) != "E-SECRET-5" {
		t.Fatalf("a 5-byte secret in a key field: %v", err)
	}
	if strings.Contains(err.Error(), short+" ") || strings.Contains(err.Error(), "\""+short+"\"") {
		t.Errorf("the refusal quotes the value: %v", err)
	}
	b.Add(root, c, vault.Path, F{"name": "k2", "key": "secret-name:good"})
	b.MustApply(root, c)
	// A hashed field: the user's password.
	c = b.Candidate(root)
	_, _, err = b.Engine.Add(root, c, system.UserPath, F{"name": "pat", "group": "read", "allowed-address": strs("192.0.2.0/24"), "password": "secret-name:short"}, commit.Placement{})
	if problemCode(err) != "E-SECRET-6" {
		t.Errorf("a password with a name: %v", err)
	}
	// Control: the same field takes a password.
	b.Add(root, c, system.UserPath, F{"name": "pat", "group": "read", "allowed-address": strs("192.0.2.0/24"), "password": newPassword(t)})
	b.MustApply(root, c)
}

// E-SECRET-2: a secret that fields use can't be removed; once they let go it can. Control: an unused one.
func TestNamedSecretRemovalWhileReferenced(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	sid := addSecret(t, b, "db", "removal-value-01", "/test/vault")
	free := addSecret(t, b, "free", "unused-value-001", "/test/vault")
	c := b.Candidate(root)
	vid := b.Add(root, c, vault.Path, F{"name": "v1", "token": "secret-name:db"})
	b.MustApply(root, c)

	c = b.Candidate(root)
	if _, err := b.Engine.Remove(root, c, system.SecretPath, sid); problemCode(err) != "E-SECRET-2" && !strings.Contains(errString(err), "E-SECRET-2") {
		t.Fatalf("removing a secret in use: %v", err)
	}
	if _, err := b.Engine.Remove(root, c, system.SecretPath, free); err != nil {
		t.Fatalf("removing an unused secret: %v", err)
	}
	if _, err := b.Engine.Remove(root, c, vault.Path, vid); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Engine.Remove(root, c, system.SecretPath, sid); err != nil {
		t.Fatalf("removing the secret once the field is gone: %v", err)
	}
	b.MustApply(root, c)
}

func errString(err error) string {
	var ce *commit.Error
	if errors.As(err, &ce) {
		s := ""
		for _, p := range ce.Problems {
			s += p.Code + " "
		}
		return s + err.Error()
	}
	if err == nil {
		return ""
	}
	return err.Error()
}

// value=auto is shown once, on the reply to the write, and nowhere else: not in the config, a read, the
// audit log, the commit log or any file under the box's directory.
func TestAutoSecretIsShownOnce(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	c := b.Candidate(root)
	_, info, err := b.Engine.Add(root, c, system.SecretPath, F{"name": "gen", "value": "auto", "usable-by": strs("/test/vault")}, commit.Placement{})
	if err != nil {
		t.Fatal(err)
	}
	if len(info.Revealed) != 1 || info.Revealed[0].Field != "value" || len(info.Revealed[0].Value) != 43 {
		t.Fatalf("revealed: %+v", info.Revealed)
	}
	generated := info.Revealed[0].Value
	if _, err := base64.RawURLEncoding.DecodeString(generated); err != nil {
		t.Errorf("not base64url: %v", err)
	}
	b.MustApply(root, c)
	if hits := filesHolding(b.Dir, generated); len(hits) != 0 {
		t.Errorf("the generated value is on disk in the clear: %v", hits)
	}
	if info2, err := b.Engine.CandidateInfoOf(root, c); err == nil && len(info2.Revealed) != 0 {
		t.Error("a later read of the candidate shows the value")
	}
	for _, e := range b.Audit() {
		if strings.Contains(e.New+e.Old+e.Detail, generated) {
			t.Errorf("the audit log holds the value: %+v", e)
		}
	}
	// The control: an explicit value reveals nothing.
	c = b.Candidate(root)
	_, info, err = b.Engine.Add(root, c, system.SecretPath, F{"name": "given", "value": "given-value-0001", "usable-by": strs("/test/vault")}, commit.Placement{})
	if err != nil || len(info.Revealed) != 0 {
		t.Errorf("a given value was revealed: %+v %v", info.Revealed, err)
	}
	// Status says the secret is set and readable.
	st, err := b.Engine.RowStatus(context.Background(), root, system.SecretPath, "gen")
	if err != nil || st["is-set"] != true || st["readable"] != true {
		t.Errorf("status: %v %v", st, err)
	}
}

// Status: who uses it, and how many retained revisions hold an older value.
func TestNamedSecretStatus(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	addSecret(t, b, "db", "status-value-001", "/test/vault")
	c := b.Candidate(root)
	vid := b.Add(root, c, vault.Path, F{"name": "v1", "token": "secret-name:db"})
	b.MustApply(root, c)
	st, err := b.Engine.RowStatus(context.Background(), root, system.SecretPath, "db")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(st["referenced-by"].(string), vault.Path+" "+vid+" token") || st["held-by-history"] != 0 || st["last-changed"] == "" {
		t.Errorf("status: %v", st)
	}
	c = b.Candidate(root)
	b.Set(root, c, system.SecretPath, "db", F{"value": "status-value-002"})
	b.MustApply(root, c)
	st, _ = b.Engine.RowStatus(context.Background(), root, system.SecretPath, "db")
	if n, _ := st["held-by-history"].(int); n < 1 {
		t.Errorf("held-by-history: %v", st["held-by-history"])
	}
}

// The every-surface search (T-SECRET-1) for a named secret: the value is planted, used by a field, and
// searched for in everything that leaves the engine or lands on disk. Zero hits, except the controls:
// an export with show-secrets holds it once for the secret and not again for the field that names it.
func TestNamedSecretValueIsOnlyInShowSecrets(t *testing.T) {
	b := vaultBox(t)
	root := b.Session("root")
	value := "PLANTED-NAMED-s3cr3t-7f3a91"
	addSecret(t, b, "db", value, "/test/vault")
	c := b.Candidate(root)
	vid := b.Add(root, c, vault.Path, F{"name": "v1", "token": "secret-name:db"})
	b.MustApply(root, c)

	if hits := filesHolding(b.Dir, value); len(hits) != 0 {
		t.Errorf("on disk in the clear: %v", hits)
	}
	for _, e := range b.Audit() {
		if hasSecret([]byte(e.New+e.Old+e.Detail+e.Path), value) {
			t.Errorf("audit entry holds it: %+v", e)
		}
	}
	text, err := b.Engine.ExportText(root)
	if err != nil {
		t.Fatal(err)
	}
	if hasSecret([]byte(text), value) {
		t.Error("the plain export holds it")
	}
	if !strings.Contains(text, "secret-name:db") {
		t.Errorf("the export doesn't say which secret the field names:\n%s", text)
	}
	bundle, err := b.Engine.Export(root, "")
	if err == nil && hasSecret(bundle, value) {
		t.Error("the JSON export without a passphrase holds it")
	}
	// Reads.
	_, cfg := b.Engine.Running()
	row, _ := cfg.Row(vault.Path, vid)
	info := b.Engine.SecretInfo(vault.Field("token"), row.Get("token"))
	if info.SecretName != "db" || info.Ref != "" || !info.IsSet {
		t.Errorf("a read of the field: %+v", info)
	}
	// Control: show-secrets has it, once: the secret's, not the field's.
	clear, err := b.Engine.ExportTextWith(root, commit.TextExportOptions{ShowSecrets: true})
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(clear, value); n != 1 {
		t.Errorf("show-secrets holds the value %d times, want 1:\n%s", n, clear)
	}
	_ = filepath.Join
	_ = os.ReadFile
}

// birdVault stands in for a routing field that holds a secret: a path BIRD's file is written from.
var birdVault = schema.Object{
	Path: "/routing/bgp/vault", Title: "Routing vault", Kind: schema.Collection, Key: "name", Help: "A test object under a routing area.",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Matching(32, `^[a-z0-9]+$`, "lower-case letters and digits"), Required: true, Impact: schema.Live, Help: "Its name."},
		{Name: "token", Type: schema.SecretType{}, Impact: schema.Live, Help: "Any secret."},
	},
}

// SECRET-BIRD-SCHEMA-1: a secret a routing field uses is refused at its own write when BIRD's file can't carry it (a
// quote or a line break), whether the value is given to the field, named by it, or written to the named secret after
// a field uses it. Each has a control that is carried (a backslash, a plain value), and the same value is fine for a
// field outside the routing areas, and for a secret no routing field uses.
func TestSecretBIRDCannotCarry(t *testing.T) {
	// One stand-in for each area BIRD's file is written from, and the first is used below.
	others := []*schema.Object{}
	for _, area := range []string{"/routing/ospf/vault", "/routing/bfd/vault", "/routing/bird/vault"} {
		o := birdVault
		o.Path = area
		others = append(others, &o)
	}
	b := testbox.NewWith(t, testbox.With{Objects: append([]*schema.Object{&vault, &birdVault}, others...)})
	root := b.Session("root")
	for _, o := range others {
		c := b.Candidate(root)
		if _, _, err := b.Engine.Add(root, c, o.Path, F{"name": "a", "token": "has\"quote"}, commit.Placement{}); problemCode(err) != "E-SECRET-7" {
			t.Errorf("a quote given to %s: %v", o.Path, err)
		}
	}
	bad := []string{"has\"quote", "line\nbreak"}
	good := `back\slash-ok-1`
	addSecret(t, b, "plain", good, "/routing", "/test/vault")
	addSecret(t, b, "quote", bad[0], "/routing", "/test/vault")
	// Given to the field.
	for _, v := range bad {
		c := b.Candidate(root)
		if _, _, err := b.Engine.Add(root, c, birdVault.Path, F{"name": "a", "token": v}, commit.Placement{}); problemCode(err) != "E-SECRET-7" {
			t.Errorf("%q given to a routing field: %v", v, err)
		}
		// The control: the same value for a field outside the routing areas.
		if _, _, err := b.Engine.Add(root, c, vault.Path, F{"name": "a", "token": v}, commit.Placement{}); err != nil {
			t.Errorf("%q given to a field outside routing: %v", v, err)
		}
	}
	c := b.Candidate(root)
	if _, _, err := b.Engine.Add(root, c, birdVault.Path, F{"name": "b", "token": good}, commit.Placement{}); err != nil {
		t.Errorf("a backslash given to a routing field: %v", err)
	}
	// Named.
	if _, _, err := b.Engine.Add(root, c, birdVault.Path, F{"name": "c", "token": "secret-name:quote"}, commit.Placement{}); problemCode(err) != "E-SECRET-7" {
		t.Errorf("a named secret with a quote bound to a routing field: %v", err)
	}
	if _, _, err := b.Engine.Add(root, c, vault.Path, F{"name": "c", "token": "secret-name:quote"}, commit.Placement{}); err != nil {
		t.Errorf("the same named secret bound outside routing: %v", err)
	}
	b.Add(root, c, birdVault.Path, F{"name": "d", "token": "secret-name:plain"})
	b.MustApply(root, c)
	// Written to a named secret a routing field already uses.
	c = b.Candidate(root)
	id := effectiveSecretID(t, b, "plain")
	if _, _, err := b.Engine.Set(root, c, system.SecretPath, id, F{"value": "now\"quoted"}, false); problemCode(err) != "E-SECRET-7" {
		t.Errorf("a quote written to a secret a routing field uses: %v", err)
	}
	if _, _, err := b.Engine.Set(root, c, system.SecretPath, id, F{"value": "fresh-value-0002"}, false); err != nil {
		t.Errorf("a plain value written to it: %v", err)
	}
}

func effectiveSecretID(t *testing.T, b *testbox.Box, name string) string {
	t.Helper()
	_, cfg := b.Engine.Running()
	for _, r := range cfg.Rows(system.SecretPath) {
		if r.Get("name").Str() == name {
			return r.ID
		}
	}
	t.Fatalf("no secret %s", name)
	return ""
}

// ruleVault is a test object whose secret has a length that depends on its kind, as an AES key's does
// on its type: the rule needs the value and another field of the row.
var ruleVault = schema.Object{
	Path: "/test/rulevault", Title: "Rule vault", Kind: schema.Collection, Key: "name", Help: "A test object with a typed secret.",
	Fields: []schema.Field{
		{Name: "name", Type: schema.Matching(32, `^[a-z0-9]+$`, "lower-case letters and digits"), Required: true, Impact: schema.Live, Help: "Its name."},
		{Name: "kind", Type: schema.Enum("short", "long"), Default: "short", Impact: schema.Live, Help: "The kind."},
		{Name: "key", Type: schema.SecretType{}, Impact: schema.Live, Help: "A key of a length the kind sets."},
	},
	SecretRule: func(r schema.Row, field string, plain []byte) (string, string, error) {
		want := 4
		if r.Get("kind").Str() == "long" {
			want = 8
		}
		if len(plain) != want {
			return "E-TEST-LEN", "key-length", errors.New("the key has the wrong length for its kind")
		}
		return "", "", nil
	},
}

// A secret that fits another field of its row is checked at commit, for a value given in the row, a
// named secret, and a change of the other field alone. Controls: the right length passes each, and a row
// that did not change is not refused.
func TestSecretRuleSeesTheRowAndTheValue(t *testing.T) {
	secretOf := func(rep *commit.Report) bool { return hasProblem(rep, "E-TEST-LEN") && rep.Status != commit.StatusApplied }
	// Each case on a box of its own: a refused candidate stays open.
	start := func() (*testbox.Box, commit.Actor, string) {
		b := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&ruleVault}})
		root := b.Session("root")
		c := b.Candidate(root)
		id := b.Add(root, c, ruleVault.Path, F{"name": "a", "kind": "short", "key": "abcd"}) // the control: the length the kind asks for
		b.MustApply(root, c)
		return b, root, id
	}
	b, root, _ := start()
	c := b.Candidate(root)
	b.Add(root, c, ruleVault.Path, F{"name": "b", "kind": "short", "key": "abcdefgh"})
	rep := b.Commit(root, c)
	if !secretOf(rep) {
		t.Fatalf("a long key for a short kind: %s %v", rep.Status, rep.Problems)
	}
	for _, p := range rep.Problems {
		if strings.Contains(p.Message, "abcdefgh") {
			t.Errorf("the refusal quotes the value: %s", p.Message)
		}
	}
	// A change of the kind alone, which leaves the stored key too short for it.
	b, root, id := start()
	c = b.Candidate(root)
	b.Set(root, c, ruleVault.Path, id, F{"kind": "long"})
	if rep := b.Commit(root, c); !secretOf(rep) {
		t.Errorf("a kind changed under its key: %s %v", rep.Status, rep.Problems)
	}
	// A named secret of the wrong length.
	b, root, _ = start()
	addSecret(t, b, "four", "wxyz", "/test/rulevault")
	c = b.Candidate(root)
	b.Add(root, c, ruleVault.Path, F{"name": "n1", "kind": "long", "key": "secret-name:four"})
	if rep := b.Commit(root, c); !secretOf(rep) {
		t.Errorf("a short named secret for a long kind: %s %v", rep.Status, rep.Problems)
	}
	// The controls: the right length by name, and a commit that leaves the row alone.
	b, root, _ = start()
	addSecret(t, b, "eight", "wxyz1234", "/test/rulevault")
	c = b.Candidate(root)
	b.Add(root, c, ruleVault.Path, F{"name": "n2", "kind": "long", "key": "secret-name:eight"})
	b.MustApply(root, c)
}

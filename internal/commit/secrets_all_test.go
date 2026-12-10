package commit_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	ctschema "flintwall.org/flintwall/internal/schema/container"
	"flintwall.org/flintwall/internal/schema/system"
)

// T-SECRET-1 and T-SECRET-2 over the real schema: a value is planted in every secret field the
// registry declares, so a secret added later is covered without anyone remembering it. Then
// everything that leaves the engine or lands on disk is searched for it, with a positive control
// for each way of looking, so a search that can't find anything fails.

func secretForms(s string) [][]byte {
	return [][]byte{[]byte(s), []byte(base64.StdEncoding.EncodeToString([]byte(s))), []byte(base64.RawStdEncoding.EncodeToString([]byte(s))),
		[]byte(base64.URLEncoding.EncodeToString([]byte(s))), []byte(hex.EncodeToString([]byte(s)))}
}

func hasSecret(data []byte, s string) bool {
	for _, f := range secretForms(s) {
		if bytes.Contains(data, f) {
			return true
		}
	}
	return false
}

func filesHolding(root, s string) []string {
	var hits []string
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if data, err := os.ReadFile(p); err == nil && hasSecret(data, s) {
				hits = append(hits, p)
			}
		}
		return nil
	})
	return hits
}

// plantValue is what a secret field is given, and the texts to search for afterwards.
type plantValue struct {
	given   string
	needles []string // the first is the value as the store keeps it
}

func plantable(t *testing.T, n int) []plantValue {
	m := fmt.Sprintf("PLANTED-%03d-s3cr3t-7f3a91", n)
	raw := m + strings.Repeat("x", 32-len(m))
	b64 := base64.StdEncoding.EncodeToString([]byte(raw))
	v6 := fmt.Sprintf("fd00:%04x:5a5a:7f3a:91c3:de00:%04x:1", n, n+1000)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	body, _, _ := strings.Cut(strings.TrimPrefix(pemText, "-----BEGIN PRIVATE KEY-----\n"), "\n")
	return []plantValue{{m, []string{m}}, {b64, []string{b64, raw}}, {v6, []string{v6}}, {pemText, []string{pemText, body}}}
}

var plantSeq int

type planter struct {
	e    *commit.Engine
	reg  *schema.Registry
	a    commit.Actor
	cand string
	made map[string]string // path to the id of a row made for others to refer to
}

// row stages a row of path with its required fields and the extra ones, making what it refers to.
func (p *planter) row(path string, extra map[string]any) (string, error) {
	o := p.reg.Object(path)
	fields := map[string]any{}
	for k, v := range schema.ExampleRow(o, func(target string) (string, bool) {
		if id, ok := p.made[target]; ok {
			return id, true
		}
		id, err := p.row(target, needs(target, ""))
		if err != nil {
			return "", false
		}
		p.made[target] = id
		return id, true
	}) {
		var plain any
		dec := json.NewDecoder(strings.NewReader(v.String()))
		dec.UseNumber()
		dec.Decode(&plain)
		fields[k] = plain
	}
	if o.Field("name") != nil && o.Field("name").Required {
		plantSeq++
		fields["name"] = fmt.Sprintf("plant%d", plantSeq)
	}
	for k, v := range extra {
		if r, ok := v.(refTo); ok {
			id, made := p.made[string(r)]
			if !made {
				var err error
				if id, err = p.row(string(r), needs(string(r), "")); err != nil {
					return "", err
				}
				p.made[string(r)] = id
			}
			v = id
		}
		fields[k] = v
	}
	if o.Kind == schema.Singleton {
		_, _, err := p.e.Set(p.a, p.cand, path, "", fields, false)
		return "", err
	}
	id, _, err := p.e.Add(p.a, p.cand, path, fields, commit.Placement{})
	return id, err
}

// regSeq numbers the registries planted, as each needs its own host.
var regSeq int

// prepare makes what a row refers to that its examples can't make alone: a container needs an
// image row, and the image a registry.
func (p *planter) prepare(path string) error {
	if path != "/container/env" {
		return nil
	}
	if _, err := p.row("/container/registry", map[string]any{"host": "registry.example.org", "signature-policy": "warn"}); err != nil {
		return err
	}
	if _, err := p.row("/container/image", map[string]any{"digest": ctschema.SampleDigest, "reference": "registry.example.org/apps/tool:1.0"}); err != nil {
		return err
	}
	id, err := p.row("/container", map[string]any{"image": "registry.example.org/apps/tool:1.0@" + ctschema.SampleDigest})
	if err != nil {
		return err
	}
	p.made["/container"] = id
	return nil
}

// needs gives, for the rows that can't be made from their examples alone, what else they need to
// be valid, such as a parent interface or a version that allows the field. Pairs of secrets that
// must come together get the other one a fixed value that isn't searched for.
// refusedAtCommit are secret fields a commit refuses for now, and why, so they can't be planted.
var refusedAtCommit = map[string]string{
	"/routing/bgp/ao-key secret": "TCP-AO needs a kernel built with CONFIG_TCP_AO",
}

// needSeq keeps the rows needs makes apart, as each plant's rows stay for the next.
var needSeq int

// refTo in what needs gives is a row of that path, made once with what it needs in turn.
type refTo string

func needs(path, field string) map[string]any {
	other := "other-value-not-searched-1"
	switch path {
	case "/routing/bgp/instance":
		needSeq++
		return map[string]any{"as": 64512 + needSeq}
	case "/routing/bgp/peer":
		needSeq++
		m := map[string]any{"remote-address": fmt.Sprintf("192.0.2.%d", needSeq%250+1), "remote-as": "internal", "instance": refTo("/routing/bgp/instance")}
		if field == "" {
			m["authentication"] = "ao" // made for an ao-key to name
		}
		return m
	case "/routing/bgp/ao-key":
		return map[string]any{"key-id": 1, "peer": refTo("/routing/bgp/peer")}
	case "/routing/ospf/instance":
		needSeq++
		return map[string]any{"instance-id": needSeq % 256}
	case "/routing/ospf/area":
		return map[string]any{"area-id": "0"}
	case "/routing/ospf/interface":
		m := map[string]any{"interfaces": []any{"lo0"}, "auth": "hmac-sha256", "area": refTo("/routing/ospf/area")}
		if field == "" {
			m["auth-key"] = other
		}
		return m
	case "/routing/ospf/auth-key":
		return map[string]any{"key-id": 2, "interface": refTo("/routing/ospf/interface")}
	case "/firewall/alias-list":
		return map[string]any{"type": "url-import", "url": "https://example.test/list.txt"}
	case "/interface/pppoe-client", "/ip/dhcp-client", "/ip/settings/interface":
		return map[string]any{"interface": "lo0"}
	case "/system/certificate":
		return map[string]any{"source": "csr", "common-name": "host.example.test"}
	case "/system/certificate/acme-account":
		return map[string]any{"eab-key-id": "kid-1", "terms-agreed": true}
	case "/system/backup/target":
		if field == "s3-secret-key" {
			return map[string]any{"type": "s3", "s3-endpoint": "https://s3.example.test", "s3-bucket": "bucket", "s3-access-key": "AKIDEXAMPLE"}
		}
		return map[string]any{"type": "sftp", "sftp-host": "198.51.100.7", "sftp-user": "backup",
			"sftp-host-key": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"}
	case "/system/trigger/action":
		return map[string]any{"type": "webhook", "when": "on-activate", "url": "https://example.test/hook"}
	case "/interface/wireguard/peer":
		return map[string]any{"public-key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}
	case "/container/registry":
		// Each attempt is committed, so each needs a host of its own (E-CT-73).
		regSeq++
		return map[string]any{"username": "plant-user", "signature-policy": "warn", "host": fmt.Sprintf("r%d.example.org", regSeq)}
	case "/system/ntp/client/server":
		return map[string]any{"address": "192.0.2.123", "key-id": 7}
	case "/system/snmp/user":
		if field == "community" {
			return map[string]any{"version": "v2c"}
		}
		m := map[string]any{"authentication-password": other, "encryption-password": other}
		delete(m, field)
		return m
	}
	return nil
}

// commitAcknowledging commits, accepting every warning a dry run raises: the plants are made for
// their secrets, not for a config anyone would run.
func commitAcknowledging(e *commit.Engine, a commit.Actor, id, msg string) (*commit.Report, error) {
	req := commit.Request{Actor: a, Candidate: id, Message: msg, DryRun: true}
	dry, err := e.Commit(context.Background(), req)
	if err != nil {
		return dry, err
	}
	for _, pr := range dry.Problems {
		if pr.Severity == schema.SevWarning {
			req.Acknowledge = append(req.Acknowledge, pr.Code)
		}
	}
	req.DryRun = false
	return e.Commit(context.Background(), req)
}

func failure(err error, rep *commit.Report) string {
	out := fmt.Sprint(err, rep.Status)
	for _, pr := range rep.Problems {
		if pr.Severity == schema.SevError {
			out += " " + pr.Path + " " + pr.Field + ": " + pr.Message
		}
	}
	return out
}

func TestEverySecretFieldIsPlantedAndFoundNowhere(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	g, err := recon.NewGraph()
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	var logs bytes.Buffer
	e, err := commit.Open(commit.Options{Root: root, Registry: reg, Graph: g, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	if _, err := e.Boot(context.Background()); err != nil {
		t.Fatal(err)
	}
	admin := commit.Actor{User: "alice", Via: "api", Perms: commit.AllPerms()}

	base, err := e.NewCandidate(admin)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Add(admin, base.ID, "/interface/loopback", map[string]any{"name": "lo0"}, commit.Placement{}); err != nil {
		t.Fatal(err)
	}
	if rep, err := commitAcknowledging(e, admin, base.ID, "base"); err != nil || rep.Status != commit.StatusApplied {
		t.Fatalf("base: %v %+v", err, rep)
	}

	// Plant one value in every secret field. The types differ in what they accept, so each
	// field is offered a plain marker, then the shapes the checks ask for.
	values := map[string][]string{}
	clearWant := map[string]string{}     // key to the word show-secrets must write
	hashedFields := map[string]string{}  // key to the path and field of a secret kept only as a hash
	carriedHashes := map[string]string{} // key to the start of the word show-secrets writes for a carried hash
	fieldsSeen := 0
	var unplanted []string
	for _, path := range reg.Paths() {
		o := reg.Object(path)
		if o.View || o.Personal {
			continue
		}
		for i := range o.Fields {
			f := &o.Fields[i]
			if !f.Secret() {
				continue
			}
			fieldsSeen++
			key := path + " " + f.Name
			ok := false
			why := ""
			for _, v := range plantable(t, fieldsSeen) {
				// Each attempt in its own candidate, so a refused one leaves nothing behind.
				c2, err := e.NewCandidate(admin)
				if err != nil {
					t.Fatal(err)
				}
				q := &planter{e: e, reg: reg, a: admin, cand: c2.ID, made: map[string]string{}}
				if err := q.prepare(path); err != nil {
					why += " ; " + err.Error()
					e.Discard(admin, c2.ID)
					continue
				}
				extra := map[string]any{f.Name: v.given}
				for k, x := range needs(path, f.Name) {
					extra[k] = x
				}
				if _, err := q.row(path, extra); err != nil {
					why += " ; " + err.Error()
					e.Discard(admin, c2.ID)
					continue
				}
				// A trigger needs a condition as well as the action holding the secret.
				if path == system.TriggerActionPath {
					if _, err := q.row(system.TriggerConditionPath, map[string]any{"trigger": q.made[system.TriggerPath], "object": "/interface/loopback/lo0", "state": "no"}); err != nil {
						why += " ; " + err.Error()
						e.Discard(admin, c2.ID)
						continue
					}
				}
				rep, err := commitAcknowledging(e, admin, c2.ID, "plant "+key)
				if err != nil || rep.Status != commit.StatusApplied {
					why += " ; " + failure(err, rep)
					e.Discard(admin, c2.ID)
					continue
				}
				values[key] = v.needles
				st := f.Type.(schema.SecretType)
				if st.Hash != nil && st.CarryHash != nil {
					// A-5730: show-secrets writes the stored hash, never the value.
					carriedHashes[key] = f.Name + "=" + schema.HashedSecretPrefix
				} else if st.Hash != nil {
					hashedFields[key] = path + " " + f.Name
				} else {
					want := v.given
					if st.Canon != nil {
						want = string(st.Canon([]byte(want)))
					}
					clearWant[key] = schema.QuoteWord(want, false)
				}
				ok = true
				break
			}
			if !ok {
				if reason, refused := refusedAtCommit[key]; refused && strings.Contains(why, "E-NOT-YET") || refused && strings.Contains(why, reason) {
					t.Logf("%s can't be planted: commit refuses it by design, %s", key, reason)
					continue
				}
				unplanted = append(unplanted, key+": "+why)
			}
		}
	}
	t.Logf("planted %d of %d secret fields; not planted: %s", len(values), fieldsSeen, strings.Join(unplanted, " | "))
	if fieldsSeen < 10 {
		t.Fatalf("only %d secret fields found in the registry: the walk isn't covering it", fieldsSeen)
	}
	if len(unplanted) > 0 {
		t.Errorf("secret fields this test could not plant, so did not check: %v", unplanted)
	}

	// A-141: show-secrets writes every non-hashed planted value in the clear, the default export
	// writes none of them, and the audit entry that follows is searched with everything else below.
	clearText, err := e.ExportTextWith(admin, commit.TextExportOptions{ShowSecrets: true})
	if err != nil {
		t.Fatalf("export show-secrets: %v", err)
	}
	plainText, _ := e.ExportText(admin)
	if !strings.HasPrefix(clearText, commit.ClearSecretsBanner+"\n") || strings.HasPrefix(plainText, commit.ClearSecretsBanner) {
		t.Errorf("the banner is on the clear export only; clear starts %q", clearText[:min(40, len(clearText))])
	}
	if len(clearWant) < 10 {
		t.Errorf("control: only %d secret fields can be checked in the clear", len(clearWant))
	}
	for key, word := range clearWant {
		if !strings.Contains(clearText, word) {
			t.Errorf("%s: show-secrets left its value out of the export", key)
		}
		if strings.Contains(plainText, word) {
			t.Errorf("%s: the default export holds its value", key)
		}
	}
	for key, pf := range hashedFields {
		for _, needle := range values[key] {
			if strings.Contains(clearText, needle) {
				t.Errorf("%s: a hashed secret's value is in the clear export", key)
			}
		}
		if !strings.Contains(clearText, "# "+pf+" is kept only as a hash") {
			t.Errorf("%s: a hashed secret isn't mentioned as left out", key)
		}
	}
	for key, start := range carriedHashes {
		for _, needle := range values[key] {
			if strings.Contains(clearText, needle) {
				t.Errorf("%s: a hashed secret's value is in the clear export", key)
			}
		}
		// The hash is one word, quoted or not, and not empty: a password's starts with $ (argon2id), a
		// token's is 64 hex digits (A-5730, A-5712).
		if !carriesHash(clearText, start) && !carriesHash(clearText, strings.Replace(start, "=", `="`, 1)) {
			t.Errorf("%s: show-secrets doesn't carry its hash", key)
		}
		if strings.Contains(plainText, schema.HashedSecretPrefix+"$") {
			t.Errorf("%s: the default export holds a hash", key)
		}
	}
	// Every hashed secret is carried today (a password's hash and an API token's sha256), so none is
	// left out; the left-out check above still runs for any hashed field without CarryHash.
	if len(carriedHashes) < 2 {
		t.Errorf("control: %d carried hashes were planted, want the password's and the token's", len(carriedHashes))
	}
	// Without backup-secrets, the same call is refused and writes nothing, with the administrator
	// above as the control.
	lowly := commit.Actor{User: "bob", Via: "api", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}}
	if out, err := e.ExportTextWith(lowly, commit.TextExportOptions{ShowSecrets: true}); err == nil || out != "" {
		t.Errorf("show-secrets without backup-secrets gave %d bytes, err %v", len(out), err)
	}
	if _, err := e.ExportText(lowly); err != nil {
		t.Errorf("control: a plain export for the same user: %v", err)
	}

	// Everything that leaves the engine.
	surfaces := map[string][]byte{"logs": logs.Bytes()}
	data, err := e.Export(admin, "")
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	surfaces["export"] = data
	text, err := e.ExportText(admin)
	if err != nil {
		t.Fatalf("export text: %v", err)
	}
	surfaces["export-text"] = []byte(text)
	h, err := e.History(0)
	if err != nil {
		t.Fatal(err)
	}
	d, _ := json.Marshal(h)
	surfaces["history"] = d
	for _, he := range h {
		if full, err := e.HistoryAt(he.Rev); err == nil {
			d, _ := json.Marshal(full)
			surfaces[fmt.Sprintf("history-%d", he.Rev)] = d
		}
	}
	_, running := e.Running()
	eff, _ := json.Marshal(e.EffectiveView(running))
	surfaces["effective"] = eff
	run, _ := json.Marshal(running)
	surfaces["running"] = run
	aud, _ := e.AuditEntries(admin, 0, 100000)
	d, _ = json.Marshal(aud)
	surfaces["audit"] = d
	if len(surfaces["history"]) < 100 || len(surfaces["audit"]) < 100 || len(surfaces["export"]) < 100 {
		t.Errorf("history, audit or export came back empty, so searching it proves nothing")
	}

	for key, needles := range values {
		for _, v := range needles {
			for name, data := range surfaces {
				if hasSecret(data, v) {
					t.Errorf("%s: %q is in %s", key, v, name)
				}
			}
			if hits := filesHolding(root, v); len(hits) > 0 {
				t.Errorf("%s: %q is on disk in %v", key, v, hits)
			}
		}
	}

	// Positive controls: the search finds a value where one is, and the secrets really are in
	// the store, so the search ran against a box that kept them.
	probe := "PLANTED-control-9d8e7f"
	canary := filepath.Join(root, "canary")
	os.WriteFile(canary, []byte(base64.StdEncoding.EncodeToString([]byte(probe))), 0o600)
	if hits := filesHolding(root, probe); len(hits) != 1 {
		t.Errorf("control: the disk search should find the canary: %v", hits)
	}
	os.Remove(canary)
	if !hasSecret([]byte(`{"x":"`+hex.EncodeToString([]byte(probe))+`"}`), probe) || hasSecret([]byte("nothing here"), probe) {
		t.Error("control: hasSecret is broken")
	}
	inStore := map[string]bool{}
	for _, ref := range running.SecretRefs(reg) {
		if got, err := e.Secrets().Get(ref); err == nil {
			inStore[string(got)] = true
		}
	}
	held := 0
	for _, needles := range values {
		if inStore[needles[0]] {
			held++
		}
	}
	if held < len(values)/2 {
		t.Errorf("control: the store holds only %d of %d planted values", held, len(values))
	}
}

// carriesHash reports whether text holds start followed by a non-empty word.
func carriesHash(text, start string) bool {
	for rest := text; ; {
		i := strings.Index(rest, start)
		if i < 0 {
			return false
		}
		rest = rest[i+len(start):]
		if rest != "" && rest[0] != ' ' && rest[0] != '\n' && rest[0] != '"' {
			return true
		}
	}
}

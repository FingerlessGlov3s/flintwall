package commit_test

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// What each export form carries across a restore, by kind of secret (exp-secrets, A-5730 to A-5734).
// The expected results are the owner's policy of 2026-12-09, not the code: show-secrets carries values and
// users' password hashes and API tokens' stored hashes; a plain export carries none and says so at its top;
// a user this box already has keeps its own password when the file's isn't here; a token's refusal for
// accounts says what to use instead.

// passwordLogin is whether user logs in over SSH with pw from source, read from the login cache on disk as
// the SSH helper reads it.
func passwordLogin(t *testing.T, b *testbox.Box, user, pw, source string) bool {
	t.Helper()
	cache, err := login.Open(filepath.Join(b.Dir, "login"), true)
	if err != nil {
		t.Fatal(err)
	}
	return cache.CheckPassword(login.Request{User: user, Password: []byte(pw), Source: source, Channel: "ssh", Now: time.Now()}) == nil
}

func noticeFor(res *commit.ImportResult, code, path, field string) *schema.Problem {
	if res == nil {
		return nil
	}
	for i, p := range res.Problems {
		if p.Code == code && p.Path == path && p.Field == field {
			return &res.Problems[i]
		}
	}
	return nil
}

// secretsSource is a box with a user's password, an API token and another secret (a tunnel's key), and its
// exports: plain and show-secrets.
type secretsSource struct {
	x            *tokenBox
	pw, tok, key string
	plain, clear string
}

func newSecretsSource(t *testing.T) *secretsSource {
	t.Helper()
	x := newTokenBox(t)
	s := &secretsSource{x: x, pw: newPassword(t), key: "exp-secrets-probe-key-0042"}
	addUser(t, x.Box, x.root, "alice", "full", s.pw, "192.0.2.0/24", "2001:db8::/32")
	c := x.Candidate(x.root)
	x.Add(x.root, c, "/test/link", F{"name": "wan0"})
	x.Add(x.root, c, "/test/tunnel", F{"name": "tun0", "parent": "wan0", "peer-key": s.key})
	x.MustApply(x.root, c)
	s.tok, _ = x.token("mon", nil)
	s.plain = exportText(t, x.Box, x.root, commit.TextExportOptions{})
	s.clear = exportText(t, x.Box, x.root, commit.TextExportOptions{ShowSecrets: true})
	return s
}

// A-5730, A-5712: show-secrets writes a user's password as its stored hash, never the password, and an API token's
// secret as its stored sha256, never the secret, and says so at its top. Restored onto a fresh box, the password
// logs in on IPv4 and IPv6 and the ORIGINAL token answers on IPv4 and IPv6, with no E-TOKEN-8. Controls: a wrong
// password and a wrong token secret are refused, and the box's own export goes back as no change.
func TestShowSecretsCarriesPasswordAndTokenHashes(t *testing.T) {
	s := newSecretsSource(t)
	if strings.Contains(s.clear, s.pw) {
		t.Fatal("the show-secrets export holds the password itself")
	}
	if !strings.Contains(s.clear, "password=\"hash:$argon2id$") && !strings.Contains(s.clear, "password=hash:$argon2id$") {
		t.Fatalf("the show-secrets export has no password hash:\n%s", s.clear)
	}
	_, secret, _ := system.ParseToken(s.tok)
	if strings.Contains(s.clear, secret) {
		t.Fatal("the show-secrets export holds the token's secret")
	}
	wantHash, _ := system.TokenHash([]byte(secret))
	if !strings.Contains(s.clear, "secret=hash:"+string(wantHash)) {
		t.Fatalf("the show-secrets export has no token hash:\n%s", s.clear)
	}
	head := strings.SplitN(s.clear, "/", 2)[0] // the comments before the first line
	for _, want := range []string{commit.ClearSecretsBanner, "2 stored hashes", "API token's secret"} {
		if !strings.Contains(head, want) {
			t.Errorf("the show-secrets header doesn't say %q:\n%s", want, head)
		}
	}
	if strings.Contains(head, "leaves out") {
		t.Errorf("the show-secrets header still says it leaves a secret out:\n%s", head)
	}
	// A plain export carries no hash of the token.
	if strings.Contains(s.plain, string(wantHash)) || strings.Contains(s.plain, "secret=hash:") {
		t.Errorf("a plain export carries the token's hash:\n%s", s.plain)
	}

	// Control: the box's own show-secrets export goes back in as no change, hashes and all.
	if _, d := importText(t, s.x.Box, s.x.root, s.clear, false); len(d.Rows) != 0 {
		t.Errorf("control: the box's own show-secrets export is a change: %+v", d.Rows)
	}

	dst := newTokenBox(t)
	if passwordLogin(t, dst.Box, "alice", s.pw, "192.0.2.7") {
		t.Fatal("control: alice logs in on the new box before any restore")
	}
	c := dst.Candidate(dst.root)
	res, err := dst.Engine.ImportText(dst.root, c, s.clear, commit.TextImportOptions{})
	if err != nil {
		t.Fatalf("import: %v", err)
	}
	for _, f := range [][2]string{{system.UserPath, "password"}, {system.TokenPath, "secret"}} {
		if p := noticeFor(res, "E-SECRET", f[0], f[1]); p != nil {
			t.Errorf("%s %s is missing after a show-secrets import: %s", f[0], f[1], p.Message)
		}
	}
	dst.MustApply(dst.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
	for _, src := range []string{"192.0.2.7", "2001:db8::7"} {
		if !passwordLogin(t, dst.Box, "alice", s.pw, src) {
			t.Errorf("alice's password did not come back with show-secrets (from %s)", src)
		}
		if passwordLogin(t, dst.Box, "alice", s.pw+"x", src) {
			t.Errorf("control: a wrong password logs in (from %s)", src)
		}
	}
	// The original token works, on both families; a token with a wrong secret does not.
	dst.mustWork(s.tok, "192.0.2.10")
	dst.mustWork(s.tok, "2001:db8::10")
	id, _, _ := system.ParseToken(s.tok)
	other, _ := system.NewTokenSecret()
	dst.mustRefuse(system.TokenString(id, other), "192.0.2.11", "wrong secret")
	dst.mustRefuse(system.TokenString(id, other), "2001:db8::11", "wrong secret")
	if back := exportText(t, dst.Box, dst.root, commit.TextExportOptions{ShowSecrets: true}); !strings.Contains(back, s.key) || !strings.Contains(back, "secret=hash:"+string(wantHash)) {
		t.Error("the tunnel's key or the token's hash did not come back")
	}
}

// A-5712: a hash is read from a file with the banner only by a user with backup-secrets. The same file as the
// administrator, the control, stores it.
func TestTokenHashNeedsBackupSecretsToImport(t *testing.T) {
	s := newSecretsSource(t)
	dst := newTokenBox(t)
	lowly := commit.Actor{User: "bob", Via: "ssh", Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermWrite: true}}
	if _, err := dst.Engine.ImportText(lowly, dst.Candidate(dst.root), s.clear, commit.TextImportOptions{}); err == nil {
		t.Error("a file with token hashes was imported without backup-secrets")
	}
	if _, err := dst.Engine.ImportText(dst.root, dst.Candidate(dst.root), s.clear, commit.TextImportOptions{}); err != nil {
		t.Errorf("control: the same file as the administrator: %v", err)
	}
}

// A-5730: a hash is read only from a file that says it holds secrets in the clear, only for a field whose hash
// is carried, and only if it is a hash this box can check. Each refusal names no value; the control is the
// same file with a good hash, which stages.
func TestCarriedHashIsCheckedOnImport(t *testing.T) {
	s := newSecretsSource(t)
	line := ""
	for _, l := range strings.Split(s.clear, "\n") {
		if strings.HasPrefix(l, system.UserPath+" add name=alice") {
			line = l
		}
	}
	if line == "" {
		t.Fatalf("no line for alice:\n%s", s.clear)
	}
	words, err := schema.Tokenize(line)
	if err != nil {
		t.Fatal(err)
	}
	good := ""
	for _, w := range words {
		if v, ok := strings.CutPrefix(w, "password="); ok {
			good = v
		}
	}
	if !strings.HasPrefix(good, schema.HashedSecretPrefix+"$argon2id$") {
		t.Fatalf("alice's password word: %q", good)
	}
	tokenHash := ""
	for _, l := range strings.Split(s.clear, "\n") {
		if strings.HasPrefix(l, system.TokenPath+" add name=mon") {
			if i := strings.Index(l, "secret=hash:"); i >= 0 {
				tokenHash = l[i+len("secret=hash:") : i+len("secret=hash:")+64]
			}
		}
	}
	if len(tokenHash) != 64 {
		t.Fatalf("no token hash in the file:\n%s", s.clear)
	}
	swapToken := func(text, with string) string {
		return strings.Replace(text, "secret=hash:"+tokenHash, "secret=hash:"+with, 1)
	}
	swap := func(text, with string) string {
		return strings.Replace(text, line, strings.Replace(line, schema.QuoteWord(good, false), schema.QuoteWord(with, false), 1), 1)
	}
	try := func(text string) error {
		dst := newTokenBox(t)
		_, err := dst.Engine.ImportText(dst.root, dst.Candidate(dst.root), text, commit.TextImportOptions{})
		return err
	}
	bad := map[string]string{
		"not a hash":                      swap(s.clear, schema.HashedSecretPrefix+"not-a-hash-0042"),
		"a hash asking for 4 GiB":         swap(s.clear, strings.Replace(good, "m=65536", "m=4194304", 1)),
		"a hash in a plain export":        swap(strings.TrimPrefix(s.clear, commit.ClearSecretsBanner+"\n"), good),
		"a token's hash, upper case":      swapToken(s.clear, strings.ToUpper(tokenHash)),
		"a token's hash, 63 digits":       swapToken(s.clear, tokenHash[1:]),
		"a token's hash, not hex":         swapToken(s.clear, "g"+tokenHash[1:]),
		"a token's hash, 65 digits":       swapToken(s.clear, tokenHash+"0"),
		"a token's hash, no plain export": swapToken(strings.TrimPrefix(s.clear, commit.ClearSecretsBanner+"\n"), tokenHash),
	}
	for name, text := range bad {
		if text == s.clear {
			t.Fatalf("%s: the file was not changed", name)
		}
		err := try(text)
		if err == nil {
			t.Errorf("%s: imported", name)
			continue
		}
		if strings.Contains(err.Error(), "argon2id$") || strings.Contains(err.Error(), "not-a-hash-0042") {
			t.Errorf("%s: the refusal quotes the value: %v", name, err)
		}
	}
	if err := try(s.clear); err != nil {
		t.Errorf("control: the file as written: %v", err)
	}
}

// A-5731: a plain export says at its top what it leaves out, by kind, and what to use for a full restore. The
// control: a box with no secret says nothing about secrets.
func TestPlainExportHeaderSaysWhatItLeavesOut(t *testing.T) {
	s := newSecretsSource(t)
	head := strings.SplitN(s.plain, "\n/", 2)[0]
	for _, want := range []string{"leaves out the values of 3 secrets", "1 user password", "1 API token secret", "1 key or other secret", "a backup with secrets", "/export json passphrase=", "/export show-secrets keeps each user's password and API token working"} {
		if !strings.Contains(head, want) {
			t.Errorf("the plain export's header doesn't say %q:\n%s", want, head)
		}
	}
	for _, id := range []string{"A-57", "MCP-", "D-8"} {
		if strings.Contains(s.plain+s.clear, id) {
			t.Errorf("an export holds an internal id %q", id)
		}
	}
	b := testbox.New(t)
	if text := exportText(t, b, b.Session("root"), commit.TextExportOptions{}); strings.Contains(text, "leaves out") || strings.Contains(text, "secret") {
		t.Errorf("control: a box with no secret: %s", text)
	}
}

// A-5731: each missing secret's notice says what carries its kind, the text import's and the JSON import's
// alike: a token's says no text export carries it and how to make a new one; the others name show-secrets.
// A-5732: a user this box has keeps its own password, with a notice, and is not counted missing; a user it
// doesn't have is. Controls: the kept password logs in, and the file's does not.
func TestRestoreNoticesByKindAndTheBoxsOwnPassword(t *testing.T) {
	s := newSecretsSource(t)
	jsonDoc, err := s.x.Engine.Export(s.x.root, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, form := range []string{"text", "json"} {
		t.Run(form, func(t *testing.T) {
			dst := newTokenBox(t)
			own := newPassword(t)
			addUser(t, dst.Box, dst.root, "alice", "full", own, "192.0.2.0/24", "2001:db8::/32")
			c := dst.Candidate(dst.root)
			var res *commit.ImportResult
			var err error
			if form == "text" {
				res, err = dst.Engine.ImportText(dst.root, c, s.plain, commit.TextImportOptions{})
			} else {
				res, err = dst.Engine.Import(dst.root, c, jsonDoc, commit.ImportOptions{})
			}
			if err != nil {
				t.Fatalf("import: %v", err)
			}
			if p := noticeFor(res, "E-SECRET", system.UserPath, "password"); p != nil {
				t.Errorf("alice, whom this box has, is counted missing: %s", p.Message)
			}
			if p := noticeFor(res, "N-IMPORT-2", system.UserPath, "password"); p == nil || !strings.HasPrefix(p.Message, "alice keeps this box's own password") {
				t.Errorf("no notice that alice keeps her password: %+v", res.Problems)
			}
			tp := noticeFor(res, "E-SECRET", system.TokenPath, "secret")
			if tp == nil || !strings.Contains(tp.Message, "plain export carries no API token's secret") || !strings.Contains(tp.Message, "secret=auto") {
				t.Errorf("the token's notice: %+v", tp)
			}
			kp := noticeFor(res, "E-SECRET", "/test/tunnel", "peer-key")
			if kp == nil || !strings.Contains(kp.Message, "/export show-secrets") || !strings.Contains(kp.Message, "a backup with secrets") || !strings.HasPrefix(kp.Message, "tun0 ") {
				t.Errorf("the key's notice: %+v", kp)
			}
			for _, p := range res.Problems {
				for _, bad := range []string{"secret:", s.key, s.pw, "A-57", "MCP-"} {
					if strings.Contains(p.Message, bad) {
						t.Errorf("a notice quotes %q: %s", bad, p.Message)
					}
				}
			}
			// Fail closed for what is missing: the token and the key.
			if rep := dst.Commit(dst.root, c); rep.Status == commit.StatusApplied {
				t.Fatal("the restore with missing secrets was applied")
			}
			// With them given, it applies, and alice logs in with this box's password, not the file's.
			dst.Set(dst.root, c, "/test/tunnel", "tun0", F{"peer-key": "exp-secrets-new-key-0043"})
			dst.Set(dst.root, c, system.TokenPath, "mon", F{"secret": "auto"})
			dst.MustApply(dst.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
			for _, src := range []string{"192.0.2.7", "2001:db8::7"} {
				if !passwordLogin(t, dst.Box, "alice", own, src) {
					t.Errorf("alice's own password does not log in after the restore (from %s)", src)
				}
				if passwordLogin(t, dst.Box, "alice", s.pw, src) {
					t.Errorf("the file's password logs in, though a plain export carries none (from %s)", src)
				}
			}
		})
	}

	// Control: a user the box doesn't have is counted missing, with the hint, and keeps nothing, not even the
	// password of another user the box has.
	dst := newTokenBox(t)
	addUser(t, dst.Box, dst.root, "bob", "full", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	res, err := dst.Engine.ImportText(dst.root, dst.Candidate(dst.root), s.plain, commit.TextImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if p := noticeFor(res, "E-SECRET", system.UserPath, "password"); p == nil || !strings.HasPrefix(p.Message, "alice ") || !strings.Contains(p.Message, "/export show-secrets") {
		t.Errorf("control: alice on a box without her: %+v", res.Problems)
	}
	if p := noticeFor(res, "N-IMPORT-2", system.UserPath, "password"); p != nil {
		t.Errorf("control: a password kept for a user the box doesn't have: %s", p.Message)
	}
}

// A-5734 (MCP-21): an API token may still not restore accounts, and its refusal now says why and what to use.
// Control: a person refused the same thing gets the refusal without the token's words.
func TestTokenAccountRefusalSaysWhatToUse(t *testing.T) {
	b := testbox.New(t)
	root := b.Session("root")
	addGroup(t, b, F{"name": "usr", "path-rules": strs("/system/user:read,write", "/test/link:read,write"), "permissions": strs("commit", "user-admin"), "login-channels": strs("ssh", "api")})
	uid := addUser(t, b, root, "tom", "usr", newPassword(t), "192.0.2.0/24", "2001:db8::/32")
	x := &tokenBox{Box: b, root: root, uid: uid}
	c := b.Candidate(root)
	_, info, err := b.Engine.Add(root, c, system.TokenPath, F{"name": "adm", "user": "tom", "scope": strs("/system/user:read,write", "/test/link:read,write"), "permissions": strs("commit", "user-admin"),
		"allowed-from": strs("192.0.2.0/24", "2001:db8::/32")}, commit.Placement{})
	if err != nil {
		t.Fatal(err)
	}
	b.MustApply(root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
	person := b.Engine.ActorFor("tom", uidOf(t, b, uid))
	person.Session = b.Session("tom").Session
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		tok := x.mustWork(info.Revealed[0].Value, src)
		for _, who := range []struct {
			name  string
			a     commit.Actor
			hint  bool
			codes string
		}{{"token from " + src, tok, true, "E-GROUP-5"}, {"person", person, false, "E-GROUP-5"}} {
			c := b.Candidate(who.a)
			msg := ""
			if _, _, err := b.Engine.Add(who.a, c, system.GroupPath, F{"name": "big", "path-rules": strs("/:read,write"), "permissions": strs("commit", "rollback"), "login-channels": strs("ssh")}, commit.Placement{}); err != nil {
				msg = err.Error()
			} else {
				rep := b.Commit(who.a, c)
				if rep.Status == commit.StatusApplied {
					t.Fatalf("%s: a group with more than it holds was applied", who.name)
				}
				for _, p := range rep.Problems {
					if p.Code == who.codes {
						msg += p.Message + "\n"
					}
				}
			}
			b.Engine.Discard(who.a, c)
			if msg == "" {
				t.Errorf("%s: no %s", who.name, who.codes)
				continue
			}
			if got := strings.Contains(msg, "restore accounts from a CLI session, or restore a backup"); got != who.hint {
				t.Errorf("%s: the token's hint is there: %v, want %v: %s", who.name, got, who.hint, msg)
			}
		}
	}
}

// A-5746: a token's own rate-limit goes through a show-secrets export and a restore, as a number and as none (the
// rate's effect on requests is TestTokenOwnRateLimitOverridesTheService). Controls: the plain export carries it too, a token with none set
// carries no line for it, and the box's own export goes back as no change.
func TestTokenRateLimitSurvivesExportAndRestore(t *testing.T) {
	x := newTokenBox(t)
	slow, _ := x.token("slow", F{"rate-limit": 7})
	x.token("free", F{"rate-limit": "none"})
	x.token("plain", nil)
	clear := exportText(t, x.Box, x.root, commit.TextExportOptions{ShowSecrets: true})
	plain := exportText(t, x.Box, x.root, commit.TextExportOptions{})
	for _, text := range []string{clear, plain} {
		for _, l := range strings.Split(text, "\n") {
			has := strings.Contains(l, "rate-limit=")
			switch {
			case strings.HasPrefix(l, system.TokenPath+" add name=slow") && !strings.Contains(l, "rate-limit=7"):
				t.Errorf("slow's line has no rate-limit=7: %s", l)
			case strings.HasPrefix(l, system.TokenPath+" add name=free") && !strings.Contains(l, "rate-limit=none"):
				t.Errorf("free's line has no rate-limit=none: %s", l)
			case strings.HasPrefix(l, system.TokenPath+" add name=plain") && has:
				t.Errorf("a token with none set carries a rate-limit: %s", l)
			}
		}
	}
	if _, d := importText(t, x.Box, x.root, clear, false); len(d.Rows) != 0 {
		t.Errorf("control: the box's own export is a change: %+v", d.Rows)
	}
	dst := newAPIBox(t)
	c := dst.Candidate(dst.root)
	if _, err := dst.Engine.ImportText(dst.root, c, clear, commit.TextImportOptions{}); err != nil {
		t.Fatalf("import: %v", err)
	}
	dst.MustApply(dst.root, c, func(r *commit.Request) { r.Acknowledge = []string{"W-TOKEN-1", "W-TOKEN-2"} })
	_, cfg := dst.Engine.Running()
	got := map[string]string{}
	for _, r := range cfg.Rows(system.TokenPath) {
		if v := r.Get("rate-limit"); !v.IsZero() {
			got[r.Get("name").Str()] = strings.Trim(v.String(), `"`)
		}
	}
	if len(got) != 2 || got["slow"] != "7" || got["free"] != "none" {
		t.Errorf("rate-limits after the restore: %v, want slow 7 and free none only", got)
	}
	// The restored token is still the original one, on both families.
	for _, src := range []string{"192.0.2.10", "2001:db8::10"} {
		dst.mustWork(slow, src)
	}
}


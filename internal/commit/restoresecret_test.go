package commit_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/testbox"
)

// A restore from a plain export can't carry a secret: the export holds references, and a new box has
// no value behind them. The import must say so at once, naming the row and the field and what
// carries a value, and the commit must refuse (fail closed). Controls: the same box takes its own
// export back with no notice, and an export made with show-secrets restores the value.
func TestRestoreFromPlainExportSaysSecretsAreMissing(t *testing.T) {
	const keyValue = "restore-probe-licence-key-0042"
	w := testbox.With{Objects: []*schema.Object{&firewall.Database}}
	src := testbox.NewWith(t, w)
	a := src.Session("root")
	src.Base(a)
	c := src.Candidate(a)
	src.Set(a, c, firewall.DBPath, "", F{"provider": "maxmind", "account-id": "123456", "license-key": keyValue})
	src.Set(a, c, "/test/tunnel", "tun0", F{"peer-key": "restore-probe-peer-key-0042"})
	src.MustApply(a, c)
	plain := exportText(t, src, a, commit.TextExportOptions{})
	clear := exportText(t, src, a, commit.TextExportOptions{ShowSecrets: true})

	// Control: the source box takes its own plain export back, with no notice.
	if res, err := src.Engine.ImportText(a, src.Candidate(a), plain, commit.TextImportOptions{}); err != nil || len(res.Problems) != 0 {
		t.Errorf("control: own export: %v %+v", err, res)
	}

	dst := testbox.NewWith(t, w)
	a2 := dst.Session("root")
	cand := dst.Candidate(a2)
	res, err := dst.Engine.ImportText(a2, cand, plain, commit.TextImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, p := range res.Problems {
		if p.Code != "E-SECRET" || p.Severity != schema.SevNotice {
			continue
		}
		found[p.Path+" "+p.Field] = p.Message
		for _, bad := range []string{"secret:", keyValue, "restore-probe-peer-key", p.ID} {
			if strings.Contains(p.Message, bad) {
				t.Errorf("the notice quotes %q: %s", bad, p.Message)
			}
		}
	}
	for _, key := range []string{"/firewall/ip-database license-key", "/test/tunnel peer-key"} {
		m, ok := found[key]
		if !ok {
			t.Errorf("no notice for %s: %+v", key, res.Problems)
			continue
		}
		if !strings.Contains(m, "show-secrets") || !strings.Contains(m, "/commit is refused") {
			t.Errorf("the notice for %s doesn't say what to do: %s", key, m)
		}
	}
	if m := found["/test/tunnel peer-key"]; !strings.HasPrefix(m, "tun0 ") {
		t.Errorf("the notice doesn't name the row: %s", m)
	}
	// Fail closed: the commit is refused, and nothing is applied.
	rep := dst.Commit(a2, cand)
	if rep.Status == commit.StatusApplied {
		t.Fatalf("a restore with missing secrets was applied: %+v", rep.Problems)
	}
	n := 0
	for _, p := range rep.Problems {
		if p.Code == "E-SECRET" && p.Severity == schema.SevError {
			n++
		}
	}
	if n != 2 {
		t.Errorf("the commit named %d missing secrets, want 2: %+v", n, rep.Problems)
	}

	// Control: with show-secrets the same restore has no notice, applies, and the values are back.
	dst2 := testbox.NewWith(t, w)
	a3 := dst2.Session("root")
	c3 := dst2.Candidate(a3)
	res, err = dst2.Engine.ImportText(a3, c3, clear, commit.TextImportOptions{})
	if err != nil || len(res.Problems) != 0 {
		t.Fatalf("control: show-secrets import: %v %+v", err, res)
	}
	dst2.MustApply(a3, c3)
	back := exportText(t, dst2, a3, commit.TextExportOptions{ShowSecrets: true})
	if !strings.Contains(back, keyValue) || !strings.Contains(back, "restore-probe-peer-key-0042") {
		t.Errorf("control: the values did not arrive:\n%s", back)
	}
}

// The same for an addon's own login: the row is the addon's singleton, the password a secret field.
// The addon is installed on the new box first, as an install precedes its settings.
func TestRestoreOfAnAddonLoginFromPlainExport(t *testing.T) {
	const pw = "addon-restore-probe-pw-0042"
	src, a, _ := addonBox(t, nil)
	sc := src.Candidate(a)
	src.Set(a, sc, "/addon/vpn", "", F{"username": "someone", "password": pw})
	src.MustApply(a, sc)
	plain := exportText(t, src, a, commit.TextExportOptions{})
	clear := exportText(t, src, a, commit.TextExportOptions{ShowSecrets: true})
	if strings.Contains(plain, pw) || !strings.Contains(plain, "/addon/vpn") || !strings.Contains(clear, pw) {
		t.Fatalf("exports:\n%s\n(clear has the value: %v)", plain, strings.Contains(clear, pw))
	}

	dst, a2, _ := addonBox(t, nil)
	cand := dst.Candidate(a2)
	res, err := dst.Engine.ImportText(a2, cand, plain, commit.TextImportOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var got *schema.Problem
	for i, p := range res.Problems {
		if p.Code == "E-SECRET" && p.Path == "/addon/vpn" && p.Field == "password" {
			got = &res.Problems[i]
		}
	}
	if got == nil || got.Severity != schema.SevNotice || !strings.Contains(got.Message, "show-secrets") || strings.Contains(got.Message, pw) {
		t.Fatalf("no notice for the addon's password: %+v", res.Problems)
	}
	if rep := dst.Commit(a2, cand); rep.Status == commit.StatusApplied {
		t.Fatalf("a restore with the addon's password missing was applied: %+v", rep.Problems)
	}

	// Control: the clear export restores the login, the value arrives, and the commit applies.
	dst2, a3, _ := addonBox(t, nil)
	c3 := dst2.Candidate(a3)
	if res, err := dst2.Engine.ImportText(a3, c3, clear, commit.TextImportOptions{}); err != nil || len(res.Problems) != 0 {
		t.Fatalf("control: %v %+v", err, res)
	}
	dst2.MustApply(a3, c3)
	if v, err := dst2.Engine.AddonSecret("addon:vpn", "/addon/vpn", "", "password"); err != nil || string(v) != pw {
		t.Errorf("control: the addon reads %q, %v", v, err)
	}
}

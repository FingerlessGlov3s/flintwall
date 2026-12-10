package host

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/update/sign"
)

// (owner's decision: allowed, with a loud warning of its own at the approval): a package
// whose list claims or publishes at the user, group, key, token or secret paths gets a warning that
// names those lines; one that asks for nothing like it gets none (the control). The install still
// goes through on the approval.
func TestAccountCapabilitiesWarnAtInstall(t *testing.T) {
	e := newEnv(t)
	h := e.open()
	const accounts = `{"claims":[{"path":"/system/user","fields":["password"]},{"path":"/system/group","fields":["permissions"]}],` +
		`"publish":["/system/user/ssh-key","/system/user/api-token","/system/user/root-key"]}`
	warn := func(w []string) string {
		for _, s := range w {
			if strings.Contains(s, "who may log in") {
				return s
			}
		}
		return ""
	}
	p := e.pkg("1.0.0", accounts)
	pv, err := h.Install(p, "", "")
	if err != nil || !pv.NeedsApproval {
		t.Fatalf("%v %+v", err, pv)
	}
	w := warn(pv.Warnings)
	if w == "" {
		t.Fatalf("no account warning: %v", pv.Warnings)
	}
	for _, line := range []string{"claim /system/user password", "claim /system/group permissions", "publish /system/user/ssh-key",
		"publish /system/user/api-token", "publish /system/user/root-key"} {
		if !strings.Contains(w, line) {
			t.Errorf("the warning does not name %q: %s", line, w)
		}
	}
	if _, err := h.Install(p, pv.Hash, ""); err != nil {
		t.Fatalf("approved, it is installed: %v", err)
	}

	// The control: a package asking for nothing of the kind is not warned.
	e2 := newEnv(t)
	h2 := e2.open()
	pv2, err := h2.Install(e2.pkg("1.0.0", `{"claims":[{"path":"/ip/address","fields":["address"]}],"network":{"ping":true}}`), "", "")
	if err != nil || warn(pv2.Warnings) != "" {
		t.Errorf("a package with no account line: %v %v", err, pv2.Warnings)
	}

	// An upgrade is warned only for what it adds: the same list is not, a new account line is.
	same, err := h.Upgrade(e.pkg("1.1.0", accounts), "", false, "")
	if err != nil || warn(same.Warnings) != "" || same.NeedsApproval {
		t.Fatalf("an upgrade adding nothing: %v %+v", err, same)
	}
	if err := h.Revert("demo"); err != nil {
		t.Fatal(err)
	}
	more, err := h.Upgrade(e.pkg("1.2.0", strings.Replace(accounts, `"publish":[`, `"publish":["/system/secret",`, 1)), "", false, "")
	if err != nil || !more.NeedsApproval || warn(more.Warnings) == "" {
		t.Fatalf("an upgrade adding an account line: %v %+v", err, more)
	}
}

// An upgrade that adds no account line drops the account warning, since the operator
// approved that reach before; but the approval was of one signer's code. When the signer changed (to
// another key, or to none) the warning stays beside the change of signer. Control: the same signer's
// upgrade of the same list carries neither.
func TestAccountWarningStaysWhenTheSignerChanges(t *testing.T) {
	const accounts = `{"claims":[{"path":"/system/user","fields":["password"]}]}`
	has := func(w []string, sub string) bool {
		for _, s := range w {
			if strings.Contains(s, sub) {
				return true
			}
		}
		return false
	}
	e := newEnv(t)
	k2, err := sign.Generate()
	if err != nil {
		t.Fatal(err)
	}
	e.trust.Keys = append(e.trust.Keys, pkg.TrustedKey{Key: k2.Public(), Project: true})
	h := e.open()
	v1 := e.pkgBy("1.0.0", accounts, &e.key, "")
	pv, _ := h.Install(v1, "", "")
	if _, err := h.Install(v1, pv.Hash, ""); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		key  *sign.SecretKey
	}{{"another key", &k2}, {"unsigned", nil}} {
		pv, err := h.Upgrade(e.pkgBy("1.1.0", accounts, c.key, ""), "", false, "")
		if err != nil || !pv.NeedsApproval || !has(pv.Warnings, "change of signer") || !has(pv.Warnings, "who may log in") {
			t.Errorf("%s: %v %+v", c.name, err, pv)
		}
	}
	pv, err = h.Upgrade(e.pkgBy("1.2.0", accounts, &e.key, ""), "", false, "")
	if err != nil || pv.NeedsApproval || has(pv.Warnings, "change of signer") || has(pv.Warnings, "who may log in") {
		t.Errorf("control, the same signer: %v %+v", err, pv)
	}
}

package certificate

import (
	"context"
	"errors"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/system"
)

// A caller's wrong argument is a 400 that names it, and a state the caller can change is a 409; a
// valid call is neither (the control).
func TestActionRefusalsAreTyped(t *testing.T) {
	now := time.Date(2026, 3, 7, 3, 0, 0, 0, time.UTC)
	s := newSub(t, memSecrets{}, &now)
	var staged []map[string]any
	env := &recon.ActionEnv{Stage: func(_, _ string, f map[string]any) error { staged = append(staged, f); return nil }}
	ctx := recon.WithActionEnv(context.Background(), env)
	for _, c := range []struct {
		what string
		path string
		name string
		args map[string]any
		arg  string
		code string
	}{
		{"an import with nothing to import", system.CertPath, "import", map[string]any{"name": "x"}, "certificate", "E-CERT-21"},
		{"a bundle that is not base64", system.CertPath, "import", map[string]any{"name": "x", "pkcs12": "!!!"}, "pkcs12", "E-CERT-16"},
		{"a certificate that is not one", system.CertPath, "import", map[string]any{"name": "x", "certificate": "not a certificate"}, "certificate", "E-CERT-18"},
		{"a request with no name in it", system.CertPath, "create-csr", map[string]any{"name": "x"}, "common-name", "E-CERT-3"},
		{"a request with a key type that is not one", system.CertPath, "create-csr", map[string]any{"name": "x", "common-name": "a.example.org", "key-type": "bogus"}, "key-type", "E-CERT-22"},
	} {
		_, err := s.Action(ctx, c.path, c.name, nil, "", c.args)
		var ae *recon.ArgError
		if !errors.As(err, &ae) || ae.Arg != c.arg || ae.Code != c.code {
			t.Errorf("%s: %v", c.what, err)
		}
	}
	// The box has no CA yet: the box's state.
	_, err := s.Action(ctx, system.CAPath, "export", nil, "", nil)
	var se *recon.StateError
	if !errors.As(err, &se) || se.Code != "E-CERT-27" {
		t.Errorf("export with no CA: %v", err)
	}
	if len(staged) != 0 {
		t.Fatalf("a refused action staged %v", staged)
	}
	// Control: the request, made right, is staged and is not refused.
	out, err := s.Action(ctx, system.CertPath, "create-csr", nil, "", map[string]any{"name": "x", "common-name": "a.example.org"})
	if err != nil || out["csr"] == nil || len(staged) != 1 {
		t.Errorf("a valid request: %v %v", out, err)
	}
}

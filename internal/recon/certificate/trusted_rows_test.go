package certificate

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/system"
)

// An ACME account's directory is checked against its trusted rows, and a row that is disabled
// or not marked trusted gives the client nothing it accepts, so the connection fails rather than
// goes on trusting a CA that was switched off. The control is the row enabled and trusted.
func TestACMEAccountTrustsOnlyEnabledTrustedRows(t *testing.T) {
	now := time.Date(2026, 11, 6, 12, 0, 0, 0, time.UTC)
	sec := memSecrets{}
	s := newSub(t, sec, &now)
	const ca, acct = "01J0000000000000000000CA01", "01J0000000000000000000AC01"
	state := func(f map[string]any) acctSpec {
		t.Helper()
		fields := map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM}
		for k, v := range f {
			fields[k] = v
		}
		c := config(t, sec,
			row{path: system.CertPath, id: ca, fields: fields},
			row{path: system.ACMEAccountPath, id: acct, fields: map[string]any{"name": "a", "directory-url": "https://acme.example.org/dir", "trusted-certs": []string{ca}}})
		return mustDesired(t, s, c).Accounts[acct]
	}
	good := state(map[string]any{"trusted": true})
	if len(good.Trusted) != 1 || good.Trusted[0] != system.SamplePEM {
		t.Fatalf("control: trusted %v", good.Trusted)
	}
	if _, err := s.httpClient(good.Trusted); err != nil {
		t.Fatalf("control: the client for the trusted row: %v", err)
	}
	for name, f := range map[string]map[string]any{
		"disabled":    {"trusted": true, "disabled": true},
		"not trusted": {"trusted": false},
	} {
		a := state(f)
		if _, err := s.httpClient(a.Trusted); err == nil {
			t.Errorf("%s: the client was made with %d trusted entries", name, len(a.Trusted))
		}
	}
}

package system_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/system"
)

// W-CERT-6: a disabled row that something still names as trusted. The near misses are an enabled row
// with the same reference, and a disabled row nothing names (T-LINT-1/2), each over a different referrer.
func TestDisabledTrustedRowStillNamedWarns(t *testing.T) {
	const ca, acct, other = "01J0000000000000000000CA01", "01J0000000000000000000AC01", "01J0000000000000000000CA02"
	pem := map[string]any{"name": "ca", "source": "imported", "certificate": system.SamplePEM, "trusted": true}
	with := func(extra map[string]any) map[string]any {
		m := map[string]any{}
		for k, v := range pem {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	acctRow := row{system.ACMEAccountPath, acct, map[string]any{"name": "a", "directory-url": "https://acme.example.org/dir", "trusted-certs": []any{ca}}}
	for name, referrer := range map[string]row{
		"an ACME account": acctRow,
		"the update":      {"/system/update", "singleton", map[string]any{"source-ca": ca}},
		"the resolver":    {"/ip/dns", "singleton", map[string]any{"trusted-certs": []any{ca}}},
		"NTS":             {"/system/ntp/client", "singleton", map[string]any{"trusted-certs": []any{ca}}},
	} {
		if !has(lint(t, row{system.CertPath, ca, with(map[string]any{"disabled": true})}, referrer), "W-CERT-6") {
			t.Errorf("%s: a disabled row it names raised no warning", name)
		}
		if has(lint(t, row{system.CertPath, ca, with(nil)}, referrer), "W-CERT-6") {
			t.Errorf("%s: the enabled row raised the warning", name)
		}
	}
	if has(lint(t, row{system.CertPath, other, with(map[string]any{"disabled": true})}, acctRow), "W-CERT-6") {
		t.Error("a disabled row nothing names raised the warning")
	}
}

package firewall

import "testing"

// N10. The account id is masked in the CLI's listings, and the licence key is a secret (never shown); both are
// declared, so a later edit that drops either fails here.
func TestIPDatabaseCredentialsAreHiddenInListings(t *testing.T) {
	var id, key bool
	for _, f := range Database.Fields {
		switch f.Name {
		case "account-id":
			id = f.Masked
		case "license-key":
			key = f.Secret()
		}
	}
	if !id || !key {
		t.Errorf("account-id masked %v, license-key secret %v", id, key)
	}
}

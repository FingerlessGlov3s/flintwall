package ppp_test

import (
	"testing"

	"flintwall.org/flintwall/internal/schema/all"
)

// Every status field that holds text a peer chose is marked as from the network, which is what
// the web UI trusts. The L2TP server's names and message, the session history's server name and end
// reason, beside the PPPoE ones. Controls: fields of ours (the client's name, the local tunnel id) are
// not marked, so the test cannot be satisfied by marking everything.
func TestStatusTextThePeerChoseIsMarkedFromTheNetwork(t *testing.T) {
	reg, err := all.Registry()
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]map[string]bool{
		"/interface/l2tp-client": {"peer-host-name": true, "peer-vendor-name": true, "last-result-code": true, "last-error-message": true,
			"local-tunnel-id": false, "peer-address": false},
		"/interface/l2tp-client/session": {"peer-host-name": true, "end-reason": true, "client": false},
		"/interface/pppoe-client": {"ac-name": true, "service-name": true, "ppp-peer-name": true},
	} {
		o := reg.Object(path)
		if o == nil {
			t.Fatalf("no object %s", path)
		}
		for name, marked := range want {
			found := false
			for _, f := range o.Status {
				if f.Name == name {
					found = true
					if got := f.Type.Meta().Untrusted; got != marked {
						t.Errorf("%s %s: from-network=%v, want %v", path, name, got, marked)
					}
				}
			}
			if !found {
				t.Errorf("%s has no status field %s", path, name)
			}
		}
	}
}

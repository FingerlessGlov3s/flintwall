package commit

import (
	"reflect"
	"testing"

	"flintwall.org/flintwall/internal/auth"
)

// A BGP peer's inherited status lists its template's values. RowStatus and StatusRows pass
// every status through statusFor, which keeps only the setting names for an actor refused the
// template's path. Controls: an actor allowed both keeps the values, and another path's status is
// untouched.
func TestPeerStatusHidesTheTemplateFromAnActorRefusedIt(t *testing.T) {
	actor := func(paths ...string) Actor {
		g := auth.Group{Name: "ops", Perms: map[string]bool{auth.PermCommit: true}}
		for _, p := range paths {
			g.Rules = append(g.Rules, auth.Rule{Prefix: p, Verbs: []string{auth.Read, auth.Write}})
		}
		return Actor{User: "x", Via: "api", Perms: map[Perm]bool{PermRead: true}, Allow: func(path, verb string) bool { return g.Check(path, verb).Allowed }}
	}
	status := func() map[string]any {
		return map[string]any{"session": "a4", "inherited": []string{"hold-time=9 from template base", "password=secret:01J0000000000000000000SECR from template base"}}
	}
	narrow := statusFor(actor("/routing/bgp/peer"), "/routing/bgp/peer", status())
	if want := []string{"hold-time from the template", "password from the template"}; !reflect.DeepEqual(narrow["inherited"], want) {
		t.Errorf("an actor refused the template reads %v, want %v", narrow["inherited"], want)
	}
	if narrow["session"] != "a4" {
		t.Errorf("the peer's own status was changed: %v", narrow)
	}
	for _, a := range []Actor{actor("/routing/bgp"), actor("/routing/bgp/peer", "/routing/bgp/template")} {
		if got := statusFor(a, "/routing/bgp/peer", status()); !reflect.DeepEqual(got, status()) {
			t.Errorf("control: an actor allowed the template reads %v", got["inherited"])
		}
	}
	other := map[string]any{"inherited": []string{"x=1 from template t"}}
	if got := statusFor(actor("/ip/route"), "/ip/route", other); !reflect.DeepEqual(got["inherited"], []string{"x=1 from template t"}) {
		t.Errorf("control: another path's status was changed: %v", got)
	}
}

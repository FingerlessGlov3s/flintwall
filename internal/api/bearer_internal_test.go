package api

import (
	"net/http"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// The peer address as the handler uses it: an IPv4-mapped peer is its IPv4 address, a zone is kept
// for a link-local one, and a plain IPv6 peer is left alone.
func TestPeerAddrForms(t *testing.T) {
	for remote, want := range map[string]string{
		"192.0.2.10:4000":          "192.0.2.10",
		"[::ffff:192.0.2.10]:4000": "192.0.2.10",
		"[2001:db8::10]:4000":      "2001:db8::10",
		"[fe80::1%lan0]:4000":      "fe80::1%lan0",
	} {
		got, err := peerAddr(&http.Request{RemoteAddr: remote})
		if err != nil || got.String() != want {
			t.Errorf("%s: %v %v, want %s", remote, got, err, want)
		}
	}
	if _, err := peerAddr(&http.Request{RemoteAddr: "garbage"}); err == nil {
		t.Error("control: garbage was taken for an address")
	}
}

// An addon's gate refuses a personal object because it is personal, not because it is unknown or
// out of scope. The same object with only that flag cleared is let through (the control), so the
// test fails if the gate stops reading the flag.
func TestAddonGateRefusesAPersonalObjectOnlyForBeingPersonal(t *testing.T) {
	segs := strings.Split(strings.Trim(system.PreferencesPath, "/"), "/")
	gate := func(personal bool) bool {
		o := system.Preferences
		o.Personal = personal
		reg, err := schema.NewRegistry([]*schema.Object{&o})
		if err != nil {
			t.Fatal(err)
		}
		return (&Server{reg: reg}).addonRoute(segs)
	}
	if gate(true) {
		t.Error("an addon reaches the personal preferences")
	}
	if !gate(false) {
		t.Error("control: the same object with the flag cleared is refused too, so the gate refuses it for another reason")
	}
	if (&Server{reg: func() *schema.Registry { r, _ := schema.NewRegistry(nil); return r }()}).addonRoute(segs) {
		t.Error("an object that does not exist is let through")
	}
}

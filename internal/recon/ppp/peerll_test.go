package ppp

import (
	"reflect"
	"testing"

	pschema "flintwall.org/flintwall/internal/schema/ppp"
)

// A BGP peer written peer%l2tp0 connects to the session's far end link-local address, which BIRD
// is given while IPv6CP is open, in one spelling, and not before or after. The multi-WAN lab found
// the core never gave it at all, so such a peer stayed disabled (T-MWAN-5).
func TestPeerLinkLocals(t *testing.T) {
	s := &Subsystem{clients: map[string]*client{}}
	c := &client{spec: Spec{ID: "id1", Name: "l2tp0", Kind: KindL2TP, Path: pschema.L2TPPath}, att: NewAttempt(KindL2TP)}
	s.clients["id1"] = c
	rec := s.rec.client("id1", "l2tp0")
	if got := s.PeerLinkLocals(); len(got) != 0 {
		t.Errorf("no session: %v", got)
	}
	rec.Current = &Session{Client: "l2tp0"}
	rec.Env = map[string]string{"LLREMOTE": "fe80::0000:0000:0000:0001"}
	c.att.IPv6CP = "req-sent"
	if got := s.PeerLinkLocals(); len(got) != 0 {
		t.Errorf("IPv6CP not open yet: %v", got)
	}
	c.att.IPv6CP = "opened"
	if got, want := s.PeerLinkLocals(), map[string]string{"l2tp0": "fe80::1"}; !reflect.DeepEqual(got, want) {
		t.Errorf("IPv6CP open: %v, wanted %v", got, want)
	}
	rec.Current = nil
	if got := s.PeerLinkLocals(); len(got) != 0 {
		t.Errorf("the session ended: %v", got)
	}
}

// LLREMOTE comes in through the hook socket, a trust boundary: a value that is not an
// IPv6 address is not handed on to BIRD's config, and an address that is not link-local isn't
// what peer%<interface> means.
func TestPeerLinkLocalsSkipsWhatIsNotAnAddress(t *testing.T) {
	s := &Subsystem{clients: map[string]*client{}}
	c := &client{spec: Spec{ID: "id1", Name: "l2tp0", Kind: KindL2TP, Path: pschema.L2TPPath}, att: NewAttempt(KindL2TP)}
	c.att.IPv6CP = "opened"
	s.clients["id1"] = c
	rec := s.rec.client("id1", "l2tp0")
	rec.Current = &Session{Client: "l2tp0"}
	for _, bad := range []string{"fe80::1; protocol static", "not-an-address", "192.0.2.1", "2001:db8::1", ""} {
		rec.Env = map[string]string{"LLREMOTE": bad}
		if got := s.PeerLinkLocals(); len(got) != 0 {
			t.Errorf("LLREMOTE %q was handed on: %v", bad, got)
		}
	}
	// Controls: a link-local with a zone, and one spelled long.
	for in, want := range map[string]string{"fe80::2%l2tp0": "fe80::2", "FE80:0:0:0:0:0:0:3": "fe80::3"} {
		rec.Env = map[string]string{"LLREMOTE": in}
		if got := s.PeerLinkLocals()["l2tp0"]; got != want {
			t.Errorf("LLREMOTE %q: %q, want %q", in, got, want)
		}
	}
}

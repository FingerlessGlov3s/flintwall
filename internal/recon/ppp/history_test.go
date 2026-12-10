package ppp

import (
	"context"
	"testing"
	"time"

	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/wan"
)

// Status shows a hook's link-local address in one spelling, RFC 5952's, whatever pppd wrote.
func TestLinkLocalIsCanonical(t *testing.T) {
	for in, want := range map[string]string{"fe80::0001:0002:0000:0004": "fe80::1:2:0:4", "FE80::1": "fe80::1", "": "", "fe80::1%ppp0": "fe80::1%ppp0"} {
		if got := canonIP(in); got != want {
			t.Errorf("%q: %q, not %q", in, got, want)
		}
	}
}

// linkOnly is an OS that only reads links: what tick needs.
type linkOnly struct {
	OS
	mtu int
}

func (l linkOnly) Link(string) LinkState { return LinkState{Exists: true, Carrier: true, MTU: l.mtu} }

// The open session's row shows the prefix delegated on its interface while it's held, and keeps it
// once the delegation is gone: the history's prefix is the one delegated during the session, and
// the row was empty until the session ended, read then or never.
func TestOpenSessionShowsItsPrefix(t *testing.T) {
	rt := wan.New(nil, nil, func() time.Time { return time.Unix(1_800_000_000, 0) })
	held := ""
	rt.SetPrefixOn(func(iface string) string {
		if iface == "ppp0" {
			return held
		}
		return "2001:db8:bad::/64"
	})
	s := &Subsystem{rt: rt, os: linkOnly{mtu: 1492}, clients: map[string]*client{}}
	c := &client{spec: Spec{ID: "id1", Name: "ppp0", Kind: KindPPPoE, Path: pschema.PPPoEPath}, att: NewAttempt(KindPPPoE)}
	s.clients["id1"] = c
	rec := s.rec.client("id1", "ppp0")
	rec.Path = pschema.PPPoEPath
	rec.Current = &Session{Client: "ppp0", Started: rt.Now().Add(-time.Minute)}
	open := func() map[string]any {
		t.Helper()
		rows, err := s.View(context.Background(), pschema.PPPoESessionPath, nil)
		if err != nil || len(rows) != 1 {
			t.Fatalf("rows %v, %v", rows, err)
		}
		return rows[0]
	}

	s.tick(c, 0)
	if p := open()["prefix"]; p != "" {
		t.Errorf("with nothing delegated, the open row's prefix is %v", p)
	}
	held = "2001:db8:ee00:1::/64"
	s.tick(c, 0)
	if p := open()["prefix"]; p != held {
		t.Errorf("the open row's prefix is %v while %s is delegated", p, held)
	}
	if m := open()["mtu"]; m != 1492 {
		t.Errorf("the open row's mtu is %v", m)
	}
	// The delegation goes before the session does: the row keeps what it had.
	held = ""
	s.tick(c, 0)
	if p := open()["prefix"]; p != "2001:db8:ee00:1::/64" {
		t.Errorf("once the delegation's gone, the open row's prefix is %v", p)
	}
	// Another delegation in the same session replaces it.
	held = "2001:db8:ee00:2::/64"
	s.tick(c, 0)
	if p := open()["prefix"]; p != held {
		t.Errorf("after a new delegation, the open row's prefix is %v", p)
	}
}

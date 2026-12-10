package certificate

import (
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// A-4006: whether the web service answers challenges on the responder's port follows the
// running config alone. A candidate that turns the web redirect on, built between two builds of the
// running config, leaves the responder's listener open under an order in flight; the control is the
// candidate built as the running one, which closes it.
func TestACandidatesDesiredLeavesTheChallengeResponder(t *testing.T) {
	now := time.Date(2026, 11, 28, 12, 0, 0, 0, time.UTC)
	s := newSub(t, memSecrets{}, &now)
	s.responder.port = freePort(t)
	defer s.responder.stop()
	running := config(t, memSecrets{})
	redirect := config(t, memSecrets{}, row{path: fwschema.WebServicePath, fields: map[string]any{"http-redirect": true, "http-port": s.responder.port}})
	if fwschema.WebRedirectPort(redirect) != s.responder.port {
		t.Fatalf("the candidate's redirect is not on the responder's port: %d", fwschema.WebRedirectPort(redirect))
	}
	build := func(c *schema.Config, running bool) {
		t.Helper()
		if _, err := s.Desired(&schema.Effective{Registry: mustReg(t), Config: c, Dynamic: s.Layer(c), Running: running}); err != nil {
			t.Fatal(err)
		}
	}
	build(running, true)
	if err := s.responder.add("tok1", "tok1.key"); err != nil || !listening(s.responder.port) {
		t.Fatalf("the control: the responder does not listen for an order (%v)", err)
	}
	build(redirect, false)
	if !listening(s.responder.port) {
		t.Error("a candidate's Desired closed the responder's listener under an order in flight")
	}
	build(redirect, true)
	if listening(s.responder.port) {
		t.Error("the control: the running config's redirect left the responder listening on its port")
	}
}

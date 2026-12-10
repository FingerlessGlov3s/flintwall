package bird

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// pass runs desired, actual and plan, as a reconcile does, and applies the plan. It returns the
// plan and the apply's error.
func (r *rig) pass(t *testing.T, e *schema.Effective) ([]recon.Op, error) {
	t.Helper()
	d := mustDesired(t, r.s, e)
	a, err := r.s.Actual(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ops := r.s.Plan(d, a)
	if err := r.s.Check(context.Background(), ops); err != nil {
		t.Fatal(err)
	}
	return ops, r.s.Apply(context.Background(), ops)
}

// dualStack is a v4 and a v6 peer, so a configure covers both families' protocols.
func dualStack(extra ...any) []row {
	rows := peerRows(extra...)
	return append(rows, row{routing.BGPPeerPath, m("name", "isp6", "instance", rid(0), "remote-address", "2001:db8::2", "remote-as", 64500, "in-filter", "in")})
}

func mustHoldDrift(ds []recon.Drift) bool {
	for _, d := range ds {
		if d.MustHold && d.Object == "bird.conf" {
			return true
		}
	}
	return false
}

// A configure BIRD refuses is not recorded as applied. The next pass plans it again and
// Verify shows the difference; once BIRD takes it, the pass after is empty (the control).
func TestRefusedConfigureIsRetried(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, dualStack()...))
	changed := effective(t, dualStack("hold-time", 30)...)
	r.c.answers["configure"] = "8002 /state/bird.conf, line 12: syntax error"
	ops, err := r.pass(t, changed)
	if kinds(ops) != "configure" || err == nil {
		t.Fatalf("a refused configure: %s, %v", kinds(ops), err)
	}
	if ops, _ := r.pass(t, changed); kinds(ops) != "configure" {
		t.Fatalf("the pass after a refused configure plans %q, not the configure again", kinds(ops))
	}
	if !mustHoldDrift(r.s.Verify(context.Background(), mustDesired(t, r.s, changed))) {
		t.Error("Verify finds nothing while BIRD runs the old config")
	}
	// The control: BIRD takes it, and nothing is left to do.
	delete(r.c.answers, "configure")
	if ops, err := r.pass(t, changed); kinds(ops) != "configure" || err != nil {
		t.Fatalf("an accepted configure: %s, %v", kinds(ops), err)
	}
	if ops, _ := r.pass(t, changed); len(ops) != 0 {
		t.Fatalf("after BIRD took it: %s", kinds(ops))
	}
	if d := r.s.Verify(context.Background(), mustDesired(t, r.s, changed)); len(d) != 0 {
		t.Errorf("drift after BIRD took it: %v", d)
	}
}

// A configure soft whose reload filters fails is retried too, as the routes haven't been
// filtered again; a control socket error on configure is the same as a refusal.
func TestFailedReloadFiltersIsRetried(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, dualStack()...))
	rows := dualStack()
	rows[1].fields["set-local-pref"] = 200
	changed := effective(t, rows...)
	r.c.errs = map[string]error{"reload filters": errors.New("control socket closed")}
	if ops, err := r.pass(t, changed); kinds(ops) != "configure-soft" || err == nil {
		t.Fatalf("a failed reload filters: %s, %v", kinds(ops), err)
	}
	if ops, _ := r.pass(t, changed); kinds(ops) != "configure-soft" {
		t.Fatalf("after a failed reload filters: %q", kinds(ops))
	}
	r.c.errs = map[string]error{"configure": errors.New("control socket closed")}
	if _, err := r.pass(t, changed); err == nil {
		t.Fatal("a socket error on configure passed")
	}
	if ops, _ := r.pass(t, changed); kinds(ops) != "configure-soft" {
		t.Fatalf("after a socket error: %q", kinds(ops))
	}
	r.c.errs = nil
	if _, err := r.pass(t, changed); err != nil {
		t.Fatal(err)
	}
	if ops, _ := r.pass(t, changed); len(ops) != 0 {
		t.Fatalf("after it worked: %s", kinds(ops))
	}
}

// BIRD answers a reload of a protocol that cannot reload (no import table, no route refresh)
// with "<name>: reload failed" and still ends the reply well. The apply restarts that protocol, so the
// routes it already has take the new filter, and only then records the model. A restart that fails is
// an error and the change is planned again. Control: a reply with no such line restarts nothing.
func TestReloadFailedRestartsTheProtocol(t *testing.T) {
	r := newRig(t)
	r.commit(t, effective(t, dualStack()...))
	rows := dualStack()
	rows[1].fields["set-local-pref"] = 200
	changed := effective(t, rows...)
	name := "bgp_" + strings.ToLower(rid(2))
	r.c.answers["reload filters"] = "8006-" + name + ": reload failed\n0000 "
	r.c.errs = map[string]error{"restart": errors.New("control socket closed")}
	if ops, err := r.pass(t, changed); kinds(ops) != "configure-soft" || err == nil {
		t.Fatalf("a reload failed whose restart failed: %s, %v", kinds(ops), err)
	}
	if ops, _ := r.pass(t, changed); kinds(ops) != "configure-soft" {
		t.Fatalf("after a failed restart the change is not planned again: %q", kinds(ops))
	}
	r.c.errs = nil
	r.c.cmds = nil
	if _, err := r.pass(t, changed); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(r.c.cmds, fmt.Sprintf("restart %q", name)) {
		t.Errorf("the protocol that could not reload was not restarted: %q", r.c.cmds)
	}
	if ops, _ := r.pass(t, changed); len(ops) != 0 {
		t.Fatalf("after the restart: %s", kinds(ops))
	}
	// Control: a good reply restarts nothing.
	delete(r.c.answers, "reload filters")
	rows[1].fields["set-local-pref"] = 300
	r.c.cmds = nil
	if _, err := r.pass(t, effective(t, rows...)); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.c.cmds {
		if strings.HasPrefix(c, "restart") {
			t.Errorf("a reload that worked restarted %q", c)
		}
	}
	if !slices.Contains(r.c.cmds, "reload filters all") {
		t.Errorf("the control did not reload: %q", r.c.cmds)
	}
}

// A first start that fails is retried as a start. With the model written first it looked
// like a BIRD that had died, and was restarted with -R and its routes flushed.
func TestFailedFirstStartIsNotACrash(t *testing.T) {
	r := newRig(t)
	e := effective(t, dualStack()...)
	r.p.failStart = true
	if ops, err := r.pass(t, e); kinds(ops) != "start" || err == nil {
		t.Fatalf("a start that fails: %s, %v", kinds(ops), err)
	}
	a, _ := r.s.Actual(context.Background())
	if a.(State).Recover {
		t.Error("a BIRD that never started looks like one that died")
	}
	if ops, _ := r.pass(t, e); kinds(ops) != "start" || r.p.starts[len(r.p.starts)-1] {
		t.Fatalf("the retry: %s, recovering %v", kinds(ops), r.p.starts)
	}
	// The control: it starts, and the pass after is empty.
	r.p.failStart = false
	if _, err := r.pass(t, e); err != nil {
		t.Fatal(err)
	}
	if ops, _ := r.pass(t, e); len(ops) != 0 {
		t.Fatalf("after the start: %s", kinds(ops))
	}
	if r.flush != 0 {
		t.Errorf("routes flushed %d times for a BIRD that never ran", r.flush)
	}
}

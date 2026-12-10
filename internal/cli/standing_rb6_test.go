package cli

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/recon/fake"
)

// A-5439: a warning acknowledged once is not printed again on every later
// commit, whatever it changes: the commit counts it in one line, /commit check lists it, and a new warning
// of the same code on another row is the only one asked about. The controls: the first commit prints the
// warning, the check lists the standing one, and the new warning is asked for and printed.
func TestAStandingWarningIsCountedNotRepeated(t *testing.T) {
	f, s := setup(t)
	warnLines := func() int { return strings.Count(s.errb.String(), "L-T01") }

	// The warning, acknowledged: printed with the commit (control).
	s.ok("/test/link disable wan0")
	s.errb.Reset()
	if code, msg := s.code("/commit acknowledge=L-T01"); code != ExitOK {
		t.Fatalf("acknowledged: %d %s", code, msg)
	}
	if warnLines() != 1 {
		t.Errorf("the commit that acknowledged it printed L-T01 %d times:\n%s", warnLines(), s.errb.String())
	}

	// A later commit of something else: not printed, counted.
	s.ok("/test/link set lan0 mtu=1450")
	s.errb.Reset()
	if code, msg := s.code("/commit"); code != ExitOK {
		t.Fatalf("a later commit: %d %s", code, msg)
	}
	if warnLines() != 0 || !strings.Contains(s.errb.String(), "1 warning acknowledged earlier still stands") {
		t.Errorf("a later commit printed:\n%s", s.errb.String())
	}
	if f.running(fake.Link.Path, "lan0", "mtu") != "1450" {
		t.Errorf("the later commit did not apply")
	}

	// The check lists it, marked (control: it is still there to read).
	s.ok("/test/link set lan0 mtu=1460")
	s.errb.Reset()
	if code, msg := s.code("/commit check"); code != ExitOK {
		t.Fatalf("check: %d %s", code, msg)
	}
	if !strings.Contains(s.errb.String(), "warning (acknowledged earlier) L-T01") {
		t.Errorf("the check does not list the standing warning:\n%s", s.errb.String())
	}

	// A new warning of the same code, on another tunnel: asked for, and printed once; the standing one
	// is counted, not printed with it.
	s.ok("/test/tunnel add name=tun1 parent=wan0")
	s.errb.Reset()
	code, msg := s.code("/commit")
	if code != ExitRefused || !strings.Contains(msg, "acknowledge=L-T01") {
		t.Fatalf("a new warning: %d %q", code, msg)
	}
	if n := strings.Count(s.errb.String(), "warning[L-T01]"); n != 1 || !strings.Contains(s.errb.String(), "1 warning acknowledged earlier still stands") {
		t.Errorf("the new warning printed %d warning lines:\n%s", n, s.errb.String())
	}
}

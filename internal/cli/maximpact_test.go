package cli

import (
	"strings"
	"testing"
)

// /commit max-impact= holds the plan to a class in the core (A-4420). The control is the same commit held to
// its own class, and a live one held to live; the refusal is read from the running revision, which stays put.
func TestCommitMaxImpact(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)

	// A live change, on both families, held to live: applies.
	s.ok("/test/route add dst=2001:db8:7::/48 via=tun0")
	s.ok("/test/route add dst=203.0.113.0/24 via=tun0")
	rev := f.rev()
	if code, msg := s.code("/commit max-impact=live"); code != ExitOK || f.rev() != rev+1 {
		t.Fatalf("a live commit held to live (control): %d %q running %d, want %d", code, msg, f.rev(), rev+1)
	}

	// A flap held to live: refused, naming the code, nothing applied, still staged.
	rev = f.rev()
	s.ok("/test/link set wan0 speed=1g")
	code, msg := s.code("/commit max-impact=live")
	if code != ExitRefused || !strings.Contains(msg, "E-COMMIT-1") || !strings.Contains(msg, "nothing was applied") {
		t.Fatalf("a flap held to live: %d %q", code, msg)
	}
	if f.rev() != rev || s.pendingNow() != 1 {
		t.Fatalf("it applied, or lost the staged change: running %d want %d, %d staged", f.rev(), rev, s.pendingNow())
	}
	// check says the same and applies nothing.
	if code, msg := s.code("/commit check max-impact=live"); code != ExitRefused || !strings.Contains(msg, "E-COMMIT-1") {
		t.Errorf("check: %d %q", code, msg)
	}
	// Held to its own class, it applies.
	if code, msg := s.code("/commit max-impact=flap"); code != ExitOK || f.rev() != rev+1 {
		t.Fatalf("held to flap: %d %q running %d", code, msg, f.rev())
	}
}

func TestCommitMaxImpactNeedsAClass(t *testing.T) {
	f, _ := setup(t)
	s := f.termSession(f.sock)
	s.ok("/test/link set wan0 mtu=1300")
	rev := f.rev()
	for _, w := range []string{"/commit max-impact=loud", "/commit max-impact"} {
		if code, _ := s.code(w); code != ExitUsage || f.rev() != rev {
			t.Errorf("%s: code %d, running %d", w, code, f.rev())
		}
	}
	if code, msg := s.code("/commit max-impact=live"); code != ExitOK {
		t.Errorf("control: %d %q", code, msg)
	}
}

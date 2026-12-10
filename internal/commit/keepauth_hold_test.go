package commit_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/login"
)

// holdPair is keepAuthPair with a hold file and a boot clock the test moves, for the older version.
func holdPair(t *testing.T) (*pair, string, *float64) {
	t.Helper()
	p := keepAuthPair(t)
	hold := filepath.Join(t.TempDir(), "run", "login-hold")
	clock := 30.0
	p.older.Options.LoginHold = hold
	p.older.Options.BootClock = func() (float64, error) { return clock, nil }
	p.older.Restart()
	return p, hold, &clock
}

// T-UPD-KEEPAUTH-9 (A-1940, KEEPAUTH-WINDOW-1): with a keep-auth file for this version, the core holds
// logins from before the boot's apply until the carry is decided, and lifts the hold then, with no
// alarm. The boot's deadline is kept, not pushed on. The controls: a version with no file, and one
// whose file is for another version, hold nothing, and a hold the boot set for them is lifted at once.
func TestKeepAuthHoldsLoginsUntilTheCarry(t *testing.T) {
	p, hold, clock := holdPair(t)
	ctx := context.Background()
	root := p.newer.Session("root")
	addUser(t, p.newer, root, "alice", "full", "Correct-horse-123", "192.0.2.0/24", "2001:db8::/32")

	// No file: nothing held, and a hold left there is lifted.
	p.older.Engine.HoldLoginsForKeepAuth()
	if h := login.ReadHold(hold, p.older.Options.BootClock); h.State != login.NotHeld {
		t.Fatalf("no file, and logins are held: %+v", h)
	}
	os.MkdirAll(filepath.Dir(hold), 0o755)
	os.WriteFile(hold, []byte("until=150\nset-by=boot\n"), 0o644)
	p.older.Engine.HoldLoginsForKeepAuth()
	if _, err := os.Stat(hold); !os.IsNotExist(err) {
		t.Fatal("no file for this version, and the boot's hold wasn't lifted")
	}

	// A file for another version: nothing held.
	if _, err := p.newer.Engine.KeepAuth(root, "0.9.0", "fw-0.9.0", true); err != nil {
		t.Fatal(err)
	}
	p.older.Engine.HoldLoginsForKeepAuth()
	if h := login.ReadHold(hold, p.older.Options.BootClock); h.State != login.NotHeld {
		t.Fatalf("a file for another version, and logins are held: %+v", h)
	}

	// The file for this version: held from before the boot's apply, 120 s by the boot clock.
	if _, err := p.newer.Engine.KeepAuth(root, "1.0.0", "fw-1.0.0", true); err != nil {
		t.Fatal(err)
	}
	p.older.Engine.HoldLoginsForKeepAuth()
	h := login.ReadHold(hold, p.older.Options.BootClock)
	if h.State != login.Held || h.Until != 30+login.HoldSeconds || h.SetBy != "core" {
		t.Fatalf("a file for this version: %+v", h)
	}
	// A core that starts again keeps the deadline.
	*clock = 80
	p.older.Engine.HoldLoginsForKeepAuth()
	if h := login.ReadHold(hold, p.older.Options.BootClock); h.Until != 30+login.HoldSeconds {
		t.Fatalf("a second start moved the deadline: %+v", h)
	}
	ok, err := p.older.Engine.ApplyKeepAuth(ctx)
	if !ok || err != nil {
		t.Fatalf("apply: %v %v", ok, err)
	}
	// Still held between the carry's commit and the lift: the carry alone doesn't open the door.
	if h := login.ReadHold(hold, p.older.Options.BootClock); h.State != login.Held {
		t.Fatalf("after the carry, before the lift: %+v", h)
	}
	p.older.Engine.LiftLoginHold(err)
	if _, err := os.Stat(hold); !os.IsNotExist(err) {
		t.Fatal("the carry is applied, and logins are still held")
	}
	if _, raised := engineAlarm(p.older.Engine, "keep-auth"); raised {
		t.Fatal("an alarm after a carry applied within the hold")
	}
	if got := userNames(p.older); !strings.Contains(got, "alice") {
		t.Fatalf("the carry: %q", got)
	}
}

// A refused carry is decided too: the hold is lifted, and the refusal's own alarm stands.
func TestKeepAuthHoldLiftedOnARefusedCarry(t *testing.T) {
	p, hold, _ := holdPair(t)
	os.MkdirAll(filepath.Dir(p.file), 0o700)
	if err := os.WriteFile(p.file, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A file that can't be read holds, as the carry decides it.
	p.older.Engine.HoldLoginsForKeepAuth()
	if h := login.ReadHold(hold, p.older.Options.BootClock); h.State != login.Held {
		t.Fatalf("an unreadable file: %+v", h)
	}
	ok, err := p.older.Engine.ApplyKeepAuth(context.Background())
	if ok || err == nil {
		t.Fatalf("an unreadable file was applied: %v %v", ok, err)
	}
	p.older.Engine.LiftLoginHold(err)
	if _, serr := os.Stat(hold); !os.IsNotExist(serr) {
		t.Fatal("the carry is refused, and logins are still held")
	}
	a, raised := engineAlarm(p.older.Engine, "keep-auth")
	if !raised || strings.Contains(a.Detail, "hold") {
		t.Fatalf("the refusal's alarm: %v %q", raised, a.Detail)
	}
}

// The bound: a carry decided after the hold ran out lifts it and raises the keep-auth alarm, saying
// logins were let in against this version's own users meanwhile. The control is the test above, a
// carry inside the hold, with no alarm.
func TestKeepAuthHoldRunsOut(t *testing.T) {
	p, hold, clock := holdPair(t)
	root := p.newer.Session("root")
	addUser(t, p.newer, root, "alice", "full", "Correct-horse-123", "192.0.2.0/24")
	if _, err := p.newer.Engine.KeepAuth(root, "1.0.0", "fw-1.0.0", true); err != nil {
		t.Fatal(err)
	}
	p.older.Engine.HoldLoginsForKeepAuth()
	*clock = 30 + login.HoldSeconds + 45
	if h := login.ReadHold(hold, p.older.Options.BootClock); h.State != login.Lapsed {
		t.Fatalf("past the bound: %+v", h)
	}
	ok, err := p.older.Engine.ApplyKeepAuth(context.Background())
	if !ok || err != nil {
		t.Fatalf("apply: %v %v", ok, err)
	}
	p.older.Engine.LiftLoginHold(err)
	if _, err := os.Stat(hold); !os.IsNotExist(err) {
		t.Fatal("the hold that ran out is still there")
	}
	a, raised := engineAlarm(p.older.Engine, "keep-auth")
	if !raised || !strings.Contains(a.Detail, "ran out 150 s after boot, 45 s before") {
		t.Fatalf("the alarm for a hold that ran out: %v %q", raised, a.Detail)
	}
}

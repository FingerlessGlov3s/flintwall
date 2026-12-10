package chrony

import (
	"context"
	"errors"
	"testing"

	"flintwall.org/flintwall/internal/recon"
)

// A change of the NTP server's clients that fails part way (the second allow) is not forgotten: when
// the commit is undone, the pass that follows plans the old list again, because chronyd was left refusing
// everyone while the core's files still hold the old list. IPv4 and IPv6 prefixes. Control: the same change
// that completes leaves the old list's files and nothing to plan once the new list is wanted.
func TestAFailedClientChangeIsPlannedAgain(t *testing.T) {
	for _, fail := range []bool{true, false} {
		failing := false
		allows := 0
		s := New(Options{Dir: t.TempDir(), Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
			if len(args) > 1 && args[len(args)-2] == "allow" && failing {
				allows++
				if fail && allows == 2 {
					return []byte("503 Not authorised"), errors.New("exit status 1")
				}
			}
			return []byte("200 OK"), nil
		}})
		ctx := context.Background()
		old := State{Run: true, Conf: "conf\n", Allow: []string{"192.0.2.0/24"}}
		if err := s.Apply(ctx, []recon.Op{{Kind: "update", Data: old}}); err != nil {
			t.Fatal(err)
		}
		failing = true
		next := State{Run: true, Conf: "conf\n", Allow: []string{"192.0.2.0/24", "2001:db8:77::/64", "198.51.100.0/24"}}
		err := s.Apply(ctx, []recon.Op{{Kind: "update", Data: next}})
		if (err != nil) != fail {
			t.Fatalf("fail=%v: apply returned %v", fail, err)
		}
		if fail {
			// The commit is undone: the old list is what is wanted again.
			act, _ := s.Actual(ctx)
			a := act.(State)
			a.Running, a.Conf = true, old.Conf
			var update bool
			for _, op := range s.Plan(old, a) {
				update = update || op.Kind == "update"
			}
			if !update {
				t.Errorf("after a failed change, the old list is not planned again")
			}
			continue
		}
		act, _ := s.Actual(ctx)
		a := act.(State)
		a.Running, a.Conf = true, next.Conf
		for _, op := range s.Plan(next, a) {
			if op.Kind == "update" {
				t.Errorf("control: a change that completed plans an update")
			}
		}
	}
}

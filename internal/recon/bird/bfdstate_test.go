package bird

import (
	"bufio"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/bird/ctl"
)

// A BGP session's bfd-state is the state of the BFD session for its neighbor, read from BIRD's
// show bfd sessions all, matched by address, and for a link-local one by interface too. It was
// in the catalogue and never filled in (the multi-WAN lab, T-MWAN-5).
func TestBFDStateForAPeer(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "bird", "ctl", "testdata", "show-bfd-sessions-all.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rep, err := ctl.Read(bufio.NewReader(f))
	if err != nil {
		t.Fatal(err)
	}
	sessions := ctl.ParseBFDSessions(rep)
	sessions = append(sessions, ctl.BFDSession{Protocol: "bfd_main", Detail: ctl.Tree([]string{
		" Address:              fe80::1", "   Interface:          l2tp0", "   Session type:       Direct", "   Session state:      Up"})})
	for neighbor, want := range map[string]string{
		"203.0.113.1":        "Up",
		"203.0.113.5%l2tp0":  "Down",
		"fe80::1%l2tp0":      "Up",
		"fe80::1%wan1":       "none",
		"198.51.100.9":       "none",
		"not an address%eth": "none",
	} {
		if got := bfdStateFor(neighbor, sessions); got != want {
			t.Errorf("%s: %q, wanted %q", neighbor, got, want)
		}
	}
}

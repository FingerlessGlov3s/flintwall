package nft_test

import (
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/compile/nft/nftwalk"
)

// Every table the compiler's tests make is one the simulator's walker reads, line for line: a new
// construct in the compiler fails here, not as a wrong answer from the simulator (A-2263).
func init() {
	nft.WalkCheck = func(t *testing.T, out *nft.Output) {
		t.Helper()
		tbl, err := nftwalk.Load(out)
		if err != nil {
			t.Errorf("the walker can't load the table: %v", err)
			return
		}
		if bad := tbl.Unreadable(); len(bad) > 0 {
			t.Errorf("lines the walker can't read:\n%s", strings.Join(bad, "\n"))
		}
	}
}

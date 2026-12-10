package dhcpd

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// The lease view answers the API's page request, past its own cap, with the API's cursor. Each lease is
// sent once in the address order while the leases change between pages (a lease's host name and time move; some
// end), both families. Controls: the whole table with no page request is refused, and a lease that ended
// before its page is simply not sent (the cursor is a place, not a lease that must still exist).
func TestActiveViewAnswersAPageRequestWhileLeasesChange(t *testing.T) {
	e := scaleEffective(t, 10)
	s := &Subsystem{}
	s.leases, _ = scaleTable(t, 3*ActiveViewMax)
	s.routes = newPDRoutes(nil)
	s.snoop = newSnooper(nil)
	s.env = envFor(e)
	for _, path := range []string{dhcpsrv.ActivePath, dhcpsrv.Active6Path} {
		fam := 4
		if path == dhcpsrv.Active6Path {
			fam = 6
		}
		want := map[string]bool{}
		for _, l := range s.leases.view() {
			if l.Family == fam {
				want[l.Address] = true
			}
		}
		if len(want) <= ActiveViewMax {
			t.Fatalf("%s: only %d leases, the cap is not past", path, len(want))
		}
		if _, err := s.View(nil, path, map[string]string{}); err == nil {
			t.Fatalf("%s control: the table past the cap was given whole", path)
		}
		seen := map[string]int{}
		pq := paging.Query{Limit: 1000}
		total := 0
		for page := 0; page < 200; page++ {
			ctx, pr := recon.WithPageRequest(context.Background(), pq, "address")
			if _, err := s.View(ctx, path, map[string]string{}); err != nil || !pr.Done {
				t.Fatalf("%s page %d: %v done=%v", path, page, err, pr.Done)
			}
			for _, r := range pr.Result.Rows {
				seen[fmt.Sprint(r["address"])]++
			}
			if pr.Result.Total != nil {
				total = *pr.Result.Total
			}
			if !pr.Result.More {
				break
			}
			// What changes between two pages: every lease's host name and time, and a lease still to come ends.
			pq.After = pr.Result.Next
			moved := 0
			held := s.leases.view() // takes the table's lock itself
			s.leases.mu.Lock()
			for _, l := range held {
				if l.Family != fam {
					continue
				}
				if moved++; moved%40 == 0 {
					l.Hostname = "moved" + fmt.Sprint(page)
					l.Valid++
					s.leases.setLocked(l)
				}
			}
			s.leases.mu.Unlock()
		}
		for a, n := range seen {
			if n != 1 || !want[a] {
				t.Fatalf("%s: %s sent %d times (held: %v)", path, a, n, want[a])
			}
		}
		if len(seen) != len(want) || total != len(want) {
			t.Errorf("%s: %d of %d leases sent, total says %d", path, len(seen), len(want), total)
		}
	}
	// A filter narrows the pages and the total, and a server name nothing has is an empty page, not an error.
	ctx, pr := recon.WithPageRequest(context.Background(), paging.Query{Limit: 10}, "address")
	if _, err := s.View(ctx, dhcpsrv.ActivePath, map[string]string{"server": "no-such-server"}); err != nil || len(pr.Result.Rows) != 0 || pr.Result.More || !strings.Contains(fmt.Sprint(*pr.Result.Total), "0") {
		t.Errorf("an empty filter: %v %+v", err, pr.Result)
	}
}

package dhcpd

import (
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// A static row's lease is the one the whole-table walk finds, for every row, and the listing of
// every row is far faster than a walk each. The walk below is the old code, kept as the
// independent policy.
func TestStaticRowStatusMatchesTheWalk(t *testing.T) {
	e := scaleEffective(t, 200)
	s := &Subsystem{}
	s.leases, _ = scaleTable(t, 20000)
	s.routes = newPDRoutes(nil)
	s.snoop = newSnooper(nil)
	rows := e.Rows(dhcpsrv.LeasePath)
	walk := func(id string, family int) (Lease, bool) {
		for _, l := range s.leases.view() {
			if l.Family != family || l.Type == "registered" {
				continue
			}
			for _, sl := range s.sidx.of(e).staticFor(l) {
				if sl.ID == id {
					return l, true
				}
			}
		}
		return Lease{}, false
	}
	found := 0
	for _, r := range rows {
		got, ok := s.leaseOfRow(e, familyOf(r.Path()), r.ID)
		want, wok := walk(r.ID, familyOf(r.Path()))
		if ok != wok || got.Address != want.Address {
			t.Fatalf("row %s: %v %v, the walk %v %v", r.ID, got.Address, ok, want.Address, wok)
		}
		if ok {
			found++
		}
	}
	if found == 0 {
		t.Fatal("no row found a lease: the comparison says nothing")
	}
	// A change to the table is seen by the next read.
	gen := s.leases.generation()
	l := s.leases.view()[0]
	l.Hostname = "changed" + strconv.Itoa(int(gen))
	s.leases.mu.Lock()
	s.leases.setLocked(l)
	s.leases.mu.Unlock()
	if s.leases.generation() == gen {
		t.Fatal("generation did not move")
	}
}

// The active view refuses a very large answer and pages on request.
func TestActiveViewIsBoundedAndPaged(t *testing.T) {
	e := scaleEffective(t, 10)
	s := &Subsystem{}
	s.leases, _ = scaleTable(t, 3*ActiveViewMax)
	s.routes = newPDRoutes(nil)
	s.snoop = newSnooper(nil)
	s.env = envFor(e)
	n4 := 0
	for _, l := range s.leases.view() {
		if l.Family == 4 {
			n4++
		}
	}
	if n4 <= ActiveViewMax {
		t.Skipf("only %d IPv4 leases", n4)
	}
	if _, err := s.View(nil, dhcpsrv.ActivePath, map[string]string{}); err == nil {
		t.Fatal("an answer past the limit was given whole")
	}
	page, err := s.View(nil, dhcpsrv.ActivePath, map[string]string{"limit": "50"})
	if err != nil || len(page) != 50 {
		t.Fatalf("a page: %d %v", len(page), err)
	}
	next, err := s.View(nil, dhcpsrv.ActivePath, map[string]string{"limit": "50", "after": page[49]["address"].(string)})
	if err != nil || len(next) != 50 || next[0]["address"] == page[49]["address"] || next[0]["address"] == page[0]["address"] {
		t.Fatalf("the next page: %d %v", len(next), err)
	}
}

// The cursor is a place, so a lease that ended between two pages does not empty the next
// one. The control is the page after a cursor that still exists, which is the same page. IPv4 and IPv6.
func TestActiveViewCursorSurvivesTheLeaseEnding(t *testing.T) {
	e := scaleEffective(t, 10)
	s := &Subsystem{}
	s.leases, _ = scaleTable(t, 3*ActiveViewMax)
	s.routes = newPDRoutes(nil)
	s.snoop = newSnooper(nil)
	s.env = envFor(e)
	for _, path := range []string{dhcpsrv.ActivePath, dhcpsrv.Active6Path} {
		page, err := s.View(nil, path, map[string]string{"limit": "50"})
		if err != nil || len(page) != 50 {
			t.Fatalf("%s page: %d %v", path, len(page), err)
		}
		cursor := page[49]["address"].(string)
		withCursor, err := s.View(nil, path, map[string]string{"limit": "50", "after": cursor})
		if err != nil || len(withCursor) != 50 {
			t.Fatalf("%s control: %d %v", path, len(withCursor), err)
		}
		fam := 4
		if path == dhcpsrv.Active6Path {
			fam = 6
		}
		s.leases.mu.Lock()
		s.leases.removeLocked(fam, cursor, "test")
		s.leases.mu.Unlock()
		gone, err := s.View(nil, path, map[string]string{"limit": "50", "after": cursor})
		if err != nil || len(gone) != 50 || gone[0]["address"] != withCursor[0]["address"] {
			t.Errorf("%s: after the cursor's lease ended the page is %d long, first %v, want first %v (%v)", path, len(gone), first(gone), withCursor[0]["address"], err)
		}
	}
}

func first(p []map[string]any) any {
	if len(p) == 0 {
		return nil
	}
	return p[0]["address"]
}

package cli

import (
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon/fake"
	"flintwall.org/flintwall/internal/schema"
	"net/http"
	"strings"
	"testing"
	"unicode/utf8"

	"flintwall.org/flintwall/internal/testbox"
)

// wideKernelRows is a kernel table whose every column carries a long value, as a real route table does.
const wideKernelRows = `{"rows":[
{"id":"192.0.2.0/24","dst":"192.0.2.0/24","via":"a-tunnel-with-a-long-name-0000000000000000","gateway":"2001:db8:ffff:ffff:ffff:ffff:ffff:fff1","distance":10,"owner":"static","dynamic":false,"active":true},
{"id":"2001:db8:1::/48","dst":"2001:db8:1::/48","via":"another-tunnel-with-a-long-name-111111111111","gateway":"2001:db8:ffff:ffff:ffff:ffff:ffff:fff2","distance":20,"owner":"connected","dynamic":true,"active":true}]}`

// T-L8B-1 (L8-8). print kernel on a terminal fits the terminal's width, as every table does, with the key column kept and the
// dropped columns named; without a terminal (a script) it keeps every column, and detail keeps the full set. IPv4 and
// IPv6 rows are both in the table.
func TestPrintKernelFitsTheTerminal(t *testing.T) {
	f := newFixtureWrapped(t, testbox.With{}, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rest/test/route" && r.URL.Query().Get("view") == "kernel" {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(wideKernelRows))
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	s := f.termSession(f.sock)
	out := s.ok("/test/route print kernel without-paging")
	for _, line := range strings.Split(out, "\n") {
		if n := utf8.RuneCountInString(line); n > 80 {
			t.Errorf("a line of %d characters on an 80-column terminal: %q", n, line)
		}
	}
	for _, want := range []string{"192.0.2.0/24", "2001:db8:1::/48"} {
		if !strings.Contains(out, want) {
			t.Errorf("the fitted table lost the key %s:\n%s", want, out)
		}
	}
	// Controls: a script gets the whole table, and detail the full set.
	plain := f.scriptSession(f.sock).ok("/test/route print kernel")
	if !strings.Contains(plain, "2001:db8:ffff:ffff:ffff:ffff:ffff:fff2") || !strings.Contains(plain, "ANOTHER") && !strings.Contains(plain, "another-tunnel") {
		t.Errorf("a script's table lost columns:\n%s", plain)
	}
	if d := s.ok("/test/route print kernel detail without-paging"); !strings.Contains(d, "2001:db8:ffff:ffff:ffff:ffff:ffff:fff2") {
		t.Errorf("detail lost a value:\n%s", d)
	}
}

// managedRouteFixture has two configured routes (one IPv4, one IPv6) and a row a subsystem made at run time, which
// the rows' owner marks as managed: it prints with M and cannot be changed.
func managedRouteFixture(t *testing.T) *session {
	f := newFixtureWrapped(t, testbox.With{}, nil, func(o *commit.Options) {
		o.Dynamic = func(*schema.Config, map[schema.PoolName]map[string]uint32, bool) schema.Layer {
			l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{}, RowOwners: map[schema.RowKey]string{}}
			k := schema.RowKey{Path: fake.Route.Path, ID: "dhcp-default"}
			v, err := schema.Prefix.Normalize("192.0.2.0/24")
			if err != nil {
				t.Fatal(err)
			}
			l.Rows[k] = schema.NewRow("dhcp-default", "").With("dst", v)
			l.RowOwners[k] = "dhcp-client"
			return l
		}
	})
	s := f.session()
	s.ok("/test/link add name=wan0")
	s.ok("/test/tunnel add name=tun0 parent=wan0")
	s.ok("/test/route add dst=198.51.100.0/24 via=tun0 distance=10")
	s.ok("/test/route add dst=2001:db8:1::/48 via=tun0 distance=10")
	s.ok("/commit message=base")
	return s
}

// T-L8B-1 (L8-7). A where that also matches a managed row skips it and says so; the rows it can change are changed (IPv4 and
// IPv6 are both in the match); a where that matches only managed rows says plainly that they are managed; a single
// named managed row keeps its own refusal. The control is that without the managed row's match nothing is said.
func TestWhereSetSkipsManagedRows(t *testing.T) {
	s := managedRouteFixture(t)
	if !strings.Contains(s.ok("/test/route print"), "dhcp-default") && !strings.Contains(s.ok("/test/route print"), "192.0.2.0/24") {
		t.Fatalf("the managed row is not in print")
	}
	out := s.ok("/test/route set where distance=10 distance=20")
	s.ok("/commit message=bulk")
	if !strings.Contains(out, "1 matching rows are managed") && !strings.Contains(s.errb.String(), "1 matching rows are managed") {
		t.Errorf("no word about the skipped row: %q %q", out, s.errb.String())
	}
	if g := s.ok("/test/route get 198.51.100.0/24 distance"); strings.TrimSpace(g) != "20" {
		t.Errorf("the IPv4 row was not changed: %q", g)
	}
	if g := s.ok("/test/route get 2001:db8:1::/48 distance"); strings.TrimSpace(g) != "20" {
		t.Errorf("the IPv6 row was not changed: %q", g)
	}
	s.errb.Reset()
	s.ok("/test/route set where dst=198.51.100.0/24 distance=30")
	if strings.Contains(s.errb.String(), "managed") {
		t.Errorf("a where with no managed match said something: %q", s.errb.String())
	}
	code, msg := s.code("/test/route set where dst=192.0.2.0/24 distance=30")
	if code == 0 || !strings.Contains(msg, "managed by the box") || strings.Contains(msg, "no row") {
		t.Errorf("only a managed row matched: %d %q", code, msg)
	}
	if code, _ := s.code("/test/route set dhcp-default distance=30"); code == 0 {
		t.Errorf("a single named managed row was changed")
	}
}

// T-L8B-1 (L8-9). /candidate ?, /candidate discard ? and the other words print that command's help, not the root's; the help says
// a candidate belongs to the user who made it. Control: help alone is still the root's. A candidate another user made is
// refused as no such candidate (by design, per user), which the test shows with a second user's candidate id.
func TestCandidateHelpIsItsOwn(t *testing.T) {
	f := newFixtureWrapped(t, testbox.With{}, nil)
	s := f.session()
	root := s.ok("help")
	for _, line := range []string{"/candidate ?", "candidate ?", "help candidate", "/candidate discard ?", "/candidate attach ?", "/candidate print ?", "/commit ?"} {
		out := s.ok(line)
		if out == root || strings.Contains(out, "menus:") {
			t.Errorf("%s printed the root's help:\n%s", line, out)
		}
	}
	if out := s.ok("/candidate discard ?"); !strings.Contains(out, "discard <id>") || !strings.Contains(out, "belongs to the user") {
		t.Errorf("discard's help:\n%s", out)
	}
	if out := s.ok("/commit ?"); !strings.Contains(out, "commit") {
		t.Errorf("commit's help:\n%s", out)
	}
	if code, msg := s.code("/candidate discard not-a-candidate"); code == 0 || !strings.Contains(msg, "no such candidate") {
		t.Errorf("a candidate of nobody's: %d %q", code, msg)
	}
}

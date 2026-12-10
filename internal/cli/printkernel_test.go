package cli

import (
	"net/http"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/testbox"
)

// kernelRows is what the kernel has on the fixture's route table: two rows of the configuration (an IPv4 and an
// IPv6 one, in the fixture's /test/route) and one each the kernel made itself, a connected IPv4 route and a link-local
// IPv6 one.
const kernelRows = `{"rows":[
{"id":"192.0.2.0/24","dst":"192.0.2.0/24","owner":"static","dynamic":false,"active":true},
{"id":"2001:db8:1::/48","dst":"2001:db8:1::/48","owner":"static","dynamic":false,"active":true},
{"id":"198.51.100.0/24","dst":"198.51.100.0/24","owner":"connected","dynamic":true,"active":true},
{"id":"fe80::/64","dst":"fe80::/64","owner":"kernel","dynamic":true,"active":true}]}`

func kernelFixture(t *testing.T) (*fixture, *session) {
	t.Helper()
	f := newFixtureWrapped(t, testbox.With{}, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rest/test/route" && r.URL.Query().Get("view") == "kernel" {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(kernelRows))
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	s := f.session()
	s.ok("/test/link add name=wan0")
	s.ok("/test/tunnel add name=tun0 parent=wan0")
	s.ok("/test/route add dst=192.0.2.0/24 via=tun0")
	s.ok("/test/route add dst=2001:db8:1::/48 via=tun0")
	s.ok("/commit message=base")
	return f, s
}

// T-R5B-1, N3. print lists the configured rows only, and print kernel lists the kernel's table, every origin, with the rows
// the kernel made flagged D. Both families; the control is plain print, which still lists only the rows of the
// configuration, and a menu that has no kernel view refuses the word.
func TestPrintKernelListsEveryOrigin(t *testing.T) {
	_, s := kernelFixture(t)
	plain := s.ok("/test/route print")
	for _, kernelOnly := range []string{"198.51.100.0/24", "fe80::/64"} {
		if strings.Contains(plain, kernelOnly) {
			t.Errorf("print lists %s, which no row names:\n%s", kernelOnly, plain)
		}
	}
	out := s.ok("/test/route print kernel")
	for _, want := range []string{"192.0.2.0/24", "2001:db8:1::/48", "198.51.100.0/24", "fe80::/64"} {
		if !strings.Contains(out, want) {
			t.Errorf("print kernel lacks %s:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		flagged := len(f) > 2 && strings.Trim(f[1], "DM") == ""
		switch {
		case strings.Contains(line, "198.51.100.0/24"), strings.Contains(line, "fe80::/64"):
			if !flagged {
				t.Errorf("a kernel row isn't flagged D: %q", line)
			}
		case strings.Contains(line, "192.0.2.0/24"), strings.Contains(line, "2001:db8:1::/48"):
			if flagged {
				t.Errorf("a static row is flagged D: %q", line)
			}
		}
	}
	if out := s.ok("/test/route print kernel where owner=connected"); !strings.Contains(out, "198.51.100.0/24") || strings.Contains(out, "fe80::") {
		t.Errorf("where on the kernel table:\n%s", out)
	}
	if out := s.ok("/test/route print kernel count-only"); strings.TrimSpace(out) != "4" {
		t.Errorf("count-only: %q", out)
	}
	if code, msg := s.code("/test/link print kernel"); code == 0 || !strings.Contains(msg, "no kernel view") {
		t.Errorf("a menu with no kernel view: %d %q", code, msg)
	}
}

// N9. A name that is both a setting and a status is one column in print status, not two.
func TestPrintStatusHasEachColumnOnce(t *testing.T) {
	o := &Object{Path: "/x", Kind: "collection", Key: "name",
		Fields: []Field{{Name: "name"}, {Name: "distance"}},
		Status: []StatusField{{Name: "distance"}, {Name: "active"}}}
	rows := []effRow{{ID: "a", Fields: map[string]effField{"name": {Value: "a"}, "distance": {Value: 1.0, Provenance: "set"}}, Status: map[string]any{"distance": 1.0, "active": true}}}
	c := &CLI{}
	seen := map[string]int{}
	for _, col := range c.columns(o, rows, printOpts{status: true}) {
		seen[col.name]++
	}
	if seen["distance"] != 1 || seen["active"] != 1 {
		t.Errorf("columns: %v", seen)
	}
}

// A-5404, lab 8 finding 4. In print kernel a row a runtime owner published (a lease's address of each family, which
// the core names by its owner) is flagged D and M, as plain print flags the row M. The controls: a row the
// configuration made is flagged neither, and a kernel row is D alone.
func TestPrintKernelFlagsAPublishedRowM(t *testing.T) {
	const rows = `{"rows":[
{"id":"a","dst":"192.0.2.114/24","owner":"/ip/dhcp-client eth1","dynamic":true},
{"id":"b","dst":"2001:db8:70::114/64","owner":"/ipv6/dhcp-client eth1","dynamic":true},
{"id":"c","dst":"203.0.113.1/24","owner":"static","dynamic":false},
{"id":"d","dst":"fe80::/64","owner":"kernel","dynamic":true}]}`
	f := newFixtureWrapped(t, testbox.With{}, func(h http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/rest/test/route" && r.URL.Query().Get("view") == "kernel" {
				w.Header().Set("Content-Type", "application/json")
				w.Write([]byte(rows))
				return
			}
			h.ServeHTTP(w, r)
		})
	})
	s := f.session()
	out := s.ok("/test/route print kernel")
	want := map[string]string{"192.0.2.114/24": "DM", "2001:db8:70::114/64": "DM", "203.0.113.1/24": "", "fe80::/64": "D"}
	for dst, flag := range want {
		found := false
		for _, line := range strings.Split(out, "\n") {
			if !strings.Contains(line, dst) {
				continue
			}
			found = true
			f := strings.Fields(line)
			got := ""
			if len(f) > 2 && strings.Trim(f[1], "DM") == "" {
				got = f[1]
			}
			if got != flag {
				t.Errorf("%s: flags %q, want %q: %q", dst, got, flag, line)
			}
		}
		if !found {
			t.Errorf("print kernel lacks %s:\n%s", dst, out)
		}
	}
}
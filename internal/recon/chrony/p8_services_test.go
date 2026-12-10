package chrony

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema/services"
)

// A public pool answers with other members each time. An address chronyd has as a source and
// that still answers (a reach register that is not empty) keeps its place when the new answer does not
// name it; one that does not answer is replaced (the control). Both families.
func TestAPoolKeepsAnsweringSourcesThatLeftTheAnswer(t *testing.T) {
	for _, c := range []struct {
		fam, mine1, mine2, other1, other2, new1, new2 string
	}{
		{"ipv4", "192.0.2.3", "192.0.2.7", "192.0.2.1", "192.0.2.2", "192.0.2.50", "192.0.2.51"},
		{"ipv6", "2001:db8::3", "2001:db8::7", "2001:db8::1", "2001:db8::2", "2001:db8::50", "2001:db8::51"},
	} {
		for _, answering := range []bool{true, false} {
			reach := "0"
			if answering {
				reach = "377"
			}
			var answer []string
			s := New(Options{Dir: t.TempDir(),
				Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
					// both held sources have the reach the case names
					return []byte("^,+," + c.mine1 + ",2,6," + reach + ",10,0,0,0\n^,+," + c.mine2 + ",2,6," + reach + ",10,0,0,0\n"), nil
				},
				Resolve: func(context.Context, string) ([]netip.Addr, error) {
					var out []netip.Addr
					for _, a := range answer {
						out = append(out, netip.MustParseAddr(a))
					}
					return out, nil
				}})
			ctx := context.Background()
			get := func() []string {
				g := s.familyAddrs("pool.example", c.fam, 2, true, true)
				slices.Sort(g)
				return g
			}
			answer = []string{c.mine1, c.mine2, c.other1, c.other2}
			get()
			s.lookupDue(ctx)
			first := get()
			if !slices.Equal(first, sortedCopy(c.mine1, c.mine2)) && !slices.Equal(first, sortedCopy(c.other1, c.other2)) && len(first) != 2 {
				t.Fatalf("%s first: %v", c.fam, first)
			}
			// Make the sources in use the two chronyd has.
			s.mu.Lock()
			s.lookups["pool.example"].addrs = []netip.Addr{netip.MustParseAddr(c.mine1), netip.MustParseAddr(c.mine2), netip.MustParseAddr(c.other1)}
			s.lookups["pool.example"].at = time.Now().Add(-time.Hour)
			s.mu.Unlock()
			answer = []string{c.new1, c.new2, c.other1, c.other2}
			s.lookupDue(ctx)
			got := get()
			want := sortedCopy(c.mine1, c.mine2)
			if !answering {
				want = got // control: the sources that are silent are replaced
				if slices.Contains(got, c.mine1) || slices.Contains(got, c.mine2) {
					t.Errorf("%s control: silent sources kept: %v", c.fam, got)
				}
				continue
			}
			if !slices.Equal(got, want) {
				t.Errorf("%s: answering sources replaced: %v, want %v", c.fam, got, want)
			}
		}
	}
}

func sortedCopy(a ...string) []string { slices.Sort(a); return a }

// The mark of a change of the clients that did not finish is not a prefix in the server's status.
// Control: the real prefixes stay.
func TestIncompleteMarkIsNotAnExpandedPrefix(t *testing.T) {
	s := New(Options{Dir: t.TempDir()})
	e := effective(t, row{path: services.NTPServerPath, fields: map[string]any{"disabled": false}})
	for _, content := range []string{incompleteMark, "192.0.2.0/24 2001:db8::/32"} {
		if err := os.WriteFile(filepath.Join(s.o.Dir, "allowed"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		m, err := s.statusIn(context.Background(), e.Rows(services.NTPServerPath)[0], false, &ntpReads{})
		if err != nil {
			t.Fatal(err)
		}
		got, _ := m["expanded-prefixes"].([]string)
		if content == incompleteMark && len(got) != 0 {
			t.Errorf("the mark is shown as a prefix: %v", got)
		}
		if content != incompleteMark && strings.Join(got, " ") != content {
			t.Errorf("control: prefixes are %v", got)
		}
	}
}

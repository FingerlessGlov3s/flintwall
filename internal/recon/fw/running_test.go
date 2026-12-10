package fw

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// A-4007: the firewall's Prepare for a config that is not the running one (a dry run,
// a commit refused at plan or check) opens no database and leaves what the running firewall reads: the
// lookups answer from the running config's files, IPv4 and IPv6, and the running config's stale and own
// prefixes stay. The candidate's own Compile still gets its own prefixes. The control is the candidate
// prepared as the running config, which swaps them.
func TestACandidatesPrepareLeavesTheRunningFirewall(t *testing.T) {
	dir, err := store.OpenDir(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, err := newAliases(Options{Now: time.Now, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.db.DeleteData(dbConfig(t, "", "")) })
	day := time.Date(2026, 11, 10, 0, 0, 0, 0, time.UTC)
	cpA, apA := writeGeo(t, t.TempDir(), "GB", 64500, "Example Networks A", day)
	cpB, apB := writeGeo(t, t.TempDir(), "FR", 64501, "Example Networks B", day.Add(72*time.Hour))
	running, cand := dbConfig(t, cpA, apA), dbConfig(t, cpB, apB)
	stale := map[*schema.Config][]netip.Prefix{
		running: {netip.MustParsePrefix("2001:db8:a::/56")},
		cand:    {netip.MustParsePrefix("2001:db8:b::/56")},
	}
	s := &Firewall{Aliases: a, staleFn: func(c *schema.Config) ([]netip.Prefix, []netip.Prefix) { return stale[c], nil }}
	prep := func(c *schema.Config, run bool) {
		s.Prepare(context.Background(), &schema.Effective{Config: c, Running: run})
	}
	answers := func(cc string) {
		t.Helper()
		for _, x := range []string{"198.51.100.7", "2001:db8:1001::7"} {
			if got := a.db.Info(netip.MustParseAddr(x))["country"]; got != cc {
				t.Errorf("%s answers %v, want %s", x, got, cc)
			}
		}
	}
	prep(running, true)
	answers("GB") // the control: the running config's databases are open
	prep(cand, false)
	answers("GB")
	if v4, v6 := a.db.Countries(cand, []string{"FR"}, nil); len(v4)+len(v6) != 0 {
		t.Errorf("a candidate's country set was read from the candidate's files: %v %v", v4, v6)
	}
	if _, p := s.preparedFor(running); len(p.stale) != 1 || p.stale[0] != stale[running][0] {
		t.Errorf("the running firewall reads the candidate's stale prefixes: %v", p.stale)
	}
	if _, p := s.preparedFor(cand); len(p.stale) != 1 || p.stale[0] != stale[cand][0] {
		t.Errorf("the candidate's own compile does not get its own prefixes: %v", p.stale)
	}
	prep(cand, true)
	answers("FR")
	if _, p := s.preparedFor(running); len(p.stale) != 1 || p.stale[0] != stale[cand][0] {
		t.Errorf("the control: the running firewall did not take the new running config's prefixes: %v", p.stale)
	}
}

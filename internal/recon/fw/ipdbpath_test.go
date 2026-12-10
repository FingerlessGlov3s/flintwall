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

// R8-RUNNING-IPDB-1: a database at another path is loaded even when its file has the same modification
// time as the one loaded, both families answering from it. Control: the same path and time keeps what is
// loaded (nothing is read again).
func TestAnotherDatabaseFileWithTheSameTimeIsLoaded(t *testing.T) {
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
	cpB, apB := writeGeo(t, t.TempDir(), "FR", 64501, "Example Networks B", day)
	s := &Firewall{Aliases: a}
	prep := func(c *schema.Config) { s.Prepare(context.Background(), &schema.Effective{Config: c, Running: true}) }
	answers := func(cc string) {
		t.Helper()
		for _, x := range []string{"198.51.100.7", "2001:db8:1001::7"} {
			if got := a.db.Info(netip.MustParseAddr(x))["country"]; got != cc {
				t.Errorf("%s answers %v, want %s", x, got, cc)
			}
		}
	}
	first := dbConfig(t, cpA, apA)
	prep(first)
	answers("GB")
	before := a.db.country
	prep(dbConfig(t, cpA, apA))
	if a.db.country != before {
		t.Error("control: the same file at the same path was read again")
	}
	prep(dbConfig(t, cpB, apB))
	answers("FR")
}

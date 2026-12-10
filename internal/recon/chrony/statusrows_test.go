package chrony

import (
	"context"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/services"
)

func ntpAddr(i int) string {
	if i%2 == 1 {
		return fmt.Sprintf("2001:db8::%x", 1+i)
	}
	return fmt.Sprintf("192.0.2.%d", 1+i%250)
}

// ntpRig is a subsystem over n sources of both families, whose chronyc is a stand-in that counts
// what it was asked and answers each source with a stratum of its own.
func ntpRig(t *testing.T, n int) (*Subsystem, func() map[string]int, []row) {
	t.Helper()
	var rows []row
	for i := 0; i < n; i++ {
		rows = append(rows, row{path: services.NTPSourcePath, id: fmt.Sprintf("01J%023d", i), fields: map[string]any{"address": ntpAddr(i)}})
	}
	calls := map[string]int{}
	s := New(Options{Dir: t.TempDir(), Exec: func(_ context.Context, _ string, args ...string) ([]byte, error) {
		cmd := strings.Join(args[2:], " ") // after -h <socket>
		calls[cmd]++
		var b strings.Builder
		for i := 0; i < n; i++ {
			a := ntpAddr(i)
			switch cmd {
			case "-c -N sources", "-c -n sources":
				fmt.Fprintf(&b, "^,+,%s,%d,6,377,10,0.001,0.002,0.003\n", a, 2+i%5)
			case "-c -n sourcestats":
				fmt.Fprintf(&b, "%s,5,3,100,0.1,0.2,0.001,0.0%d\n", a, i%10)
			case "-c -n authdata":
				fmt.Fprintf(&b, "%s,NTS,1,15,256,0\n", a)
			case "-c -n selectdata":
				fmt.Fprintf(&b, "+,%s,+,,,,,,,,,,\n", a)
			}
		}
		if strings.HasPrefix(cmd, "-c ntpdata ") {
			f := make([]string, 26)
			for i := range f {
				f[i] = "x"
			}
			f[3] = "local-" + strings.TrimPrefix(cmd, "-c ntpdata ")
			return []byte(strings.Join(f, ",")), nil
		}
		return []byte(b.String()), nil
	}})
	return s, func() map[string]int { return calls }, rows
}

// A listing of sources runs each of chronyc's source lists once, and each row's answer is the
// answer it would have given alone, drawn from its own address.
func TestStatusRowsReadsTheSourceListsOnce(t *testing.T) {
	const n = 10
	s, calls, rows := ntpRig(t, n)
	e := effective(t, rows...)
	er := e.Rows(services.NTPSourcePath)
	ctx := context.Background()
	reads := &ntpReads{}
	var got []recon.RowStatus
	for _, r := range er {
		m, err := s.statusIn(ctx, r, true, reads)
		got = append(got, recon.RowStatus{Status: m, Err: err})
	}
	for _, c := range []string{"-c -N sources", "-c -n sources", "-c -n sourcestats", "-c -n authdata", "-c -n selectdata"} {
		if calls()[c] != 1 {
			t.Errorf("%q ran %d times for the listing, wanted 1", c, calls()[c])
		}
	}
	for i, r := range er {
		want, err := s.statusIn(ctx, r, true, &ntpReads{})
		if err != nil || got[i].Err != nil {
			t.Fatal(err, got[i].Err)
		}
		if !reflect.DeepEqual(want, got[i].Status) {
			t.Errorf("row %d: listing %v, alone %v", i, got[i].Status, want)
		}
		if sel := got[i].Status["selection-state"].([]string); len(sel) != 1 || sel[0] != "+" {
			t.Errorf("row %d: selection state %v", i, sel)
		}
		addrs := got[i].Status["address"].([]string)
		if len(addrs) != 1 || addrs[0] != r.Get("address").Str() {
			t.Errorf("row %d (%s): addresses %v", i, r.Get("address").Str(), addrs)
		}
	}
	// The control: a row at a time runs each list for every row.
	if c := calls()["-c -n sources"]; c != 1+n {
		t.Errorf("row by row left %d reads of the sources, wanted %d", c, 1+n)
	}
	var _ recon.ListStatusSource = s
}

// FW_MEASURE=1: chronyc processes a listing of n sources would start, as counted here; the
// time is the stand-in's, so it is the count that matters.
func TestMeasureNTPStatusListing(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("a measurement; FW_MEASURE=1")
	}
	const n = 50
	s, calls, rows := ntpRig(t, n)
	er := effective(t, rows...).Rows(services.NTPSourcePath)
	ctx := context.Background()
	total := func() int {
		c := 0
		for _, v := range calls() {
			c += v
		}
		return c
	}
	t0 := time.Now()
	for _, r := range er {
		s.statusIn(ctx, r, true, &ntpReads{})
	}
	each, eachRuns := time.Since(t0), total()
	t0 = time.Now()
	reads := &ntpReads{}
	for _, r := range er {
		s.statusIn(ctx, r, true, reads)
	}
	t.Logf("%d sources: a row at a time %d chronyc runs (%v of parsing); one listing %d runs (%v)", n, eachRuns, each, total()-eachRuns, time.Since(t0))
}

// The NTP client's status is held to its declared types, which the core enforces and logs at error severity
// when a value does not fit: every value it answers, with the daemon stopped, running with no source and
// running with sources of both families, must pass the same check. The control is the check itself refusing
// the older list of maps.
func TestClientStatusFitsItsDeclaredTypes(t *testing.T) {
	declared := map[string]schema.Type{}
	for _, f := range services.NTPClient.Status {
		declared[f.Name] = f.Type
	}
	check := func(name string, st map[string]any) {
		t.Helper()
		for k, v := range st {
			ty, ok := declared[k]
			if !ok {
				t.Errorf("%s: %s is not declared", name, k)
				continue
			}
			nv, keep := schema.NormalizeStatusValue(ty, v)
			if !keep {
				continue
			}
			if err := schema.CheckStatusValue(ty, nv); err != nil {
				t.Errorf("%s: %s %v: %v", name, k, v, err)
			}
		}
	}
	s, _, rows := ntpRig(t, 4)
	client := row{path: services.NTPClientPath, fields: map[string]any{}}
	withSources := effective(t, append([]row{client}, rows...)...)
	noSources := effective(t, client)
	ctx := context.Background()
	check("stopped, no source", mustStatus(t, s, ctx, noSources, false))
	check("running, no source", mustStatus(t, s, ctx, noSources, true))
	st := mustStatus(t, s, ctx, withSources, true)
	check("running, sources", st)
	if l, ok := st["sources"].([]string); !ok || len(l) != 4 || !strings.Contains(l[1], "2001:db8::") {
		t.Errorf("sources = %v", st["sources"])
	}
	if err := schema.CheckStatusValue(declared["sources"], []map[string]string{{"address": "192.0.2.1"}}); err == nil {
		t.Error("control: a list of maps passes the check")
	}
}

func mustStatus(t *testing.T, s *Subsystem, ctx context.Context, e *schema.Effective, running bool) map[string]any {
	t.Helper()
	st, err := s.statusIn(ctx, e.Rows(services.NTPClientPath)[0], running, &ntpReads{})
	if err != nil {
		t.Fatal(err)
	}
	return st
}

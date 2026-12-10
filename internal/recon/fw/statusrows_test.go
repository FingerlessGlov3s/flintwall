package fw

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// listingRig is a firewall over nz zones and nr rules of both families, whose nft is a stand-in
// that counts what it was asked and answers counters, a different count for each rule.
func listingRig(t testing.TB, nz, nr int, perCall time.Duration) (*Firewall, *schema.Effective, *[]string) {
	t.Helper()
	zones := []map[string]any{}
	var policies []map[string]any
	for i := 0; i < nz; i++ {
		zones = append(zones, map[string]any{"name": fmt.Sprintf("Z%d", i), "interfaces": []string{fmt.Sprintf("eth%d", i)}})
		policies = append(policies, map[string]any{"from": fmt.Sprintf("Z%d", i), "to": fmt.Sprintf("Z%d", (i+1)%nz), "default-action": "drop"})
	}
	var rules []map[string]any
	for i := 0; i < nr; i++ {
		src := fmt.Sprintf("192.0.2.%d", 1+i%250)
		if i%2 == 1 {
			src = fmt.Sprintf("2001:db8::%x", 1+i)
		}
		rules = append(rules, map[string]any{"name": fmt.Sprintf("r%d", i), "from": "Z0", "to": "Z1", "src-address": []string{src}, "action": "accept"})
	}
	e := effectiveOf(t, map[string][]map[string]any{fwschema.ZonePath: zones, fwschema.PolicyPath: policies, fwschema.RulePath: rules})
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	calls := &[]string{}
	f.fakeNft = func(_ string, args []string) (string, error) {
		*calls = append(*calls, strings.Join(args, " "))
		time.Sleep(perCall)
		if len(args) > 2 && args[2] == "counters" {
			var items []map[string]any
			for i, r := range e.Rows(fwschema.RulePath) {
				items = append(items, map[string]any{"counter": map[string]any{"name": nft.RowCounter(r.ID), "packets": 100 + i, "bytes": 1000 + i}})
			}
			b, _ := json.Marshal(map[string]any{"nftables": items})
			return string(b), nil
		}
		return `{"nftables":[]}`, nil
	}
	return f, e, calls
}

func nftCalls(calls []string, what string) int {
	n := 0
	for _, c := range calls {
		if strings.Contains(c, what) {
			n++
		}
	}
	return n
}

// A listing of rules and policies reads the table's counters and lints the config once, and each
// row's answer is what that row asked alone would have said.
func TestStatusRowsAnswersWhatRowStatusDoes(t *testing.T) {
	f, e, calls := listingRig(t, 5, 12, 0)
	ctx := context.Background()
	for _, path := range []string{fwschema.RulePath, fwschema.PolicyPath, fwschema.ZonePath} {
		rows := e.Rows(path)
		if len(rows) < 5 {
			t.Fatalf("%s: %d rows", path, len(rows))
		}
		*calls = nil
		got := f.StatusRows(ctx, path, rows)
		if len(got) != len(rows) {
			t.Fatalf("%s: %d answers for %d rows", path, len(got), len(rows))
		}
		wantCalls := 1
		if path == fwschema.ZonePath {
			wantCalls = 0
		}
		if n := nftCalls(*calls, "list counters"); n != wantCalls {
			t.Errorf("%s: %d counter reads for the listing, wanted %d", path, n, wantCalls)
		}
		for i, r := range rows {
			want, err := f.Status(ctx, r)
			if err != nil || got[i].Err != nil {
				t.Fatalf("%s %d: %v %v", path, i, err, got[i].Err)
			}
			if !reflect.DeepEqual(want, got[i].Status) {
				t.Errorf("%s row %d: listing %v, alone %v", path, i, got[i].Status, want)
			}
		}
	}
	// The values are the counters read, a different number for each rule (a positive control for
	// a listing that answered every row from one row's counters).
	rows := e.Rows(fwschema.RulePath)
	got := f.StatusRows(ctx, fwschema.RulePath, rows)
	if got[0].Status["packets"] == got[7].Status["packets"] || got[7].Status["packets"].(uint64) != 107 {
		t.Errorf("packets %v and %v", got[0].Status["packets"], got[7].Status["packets"])
	}
	// The control: a row at a time reads the counters for each.
	*calls = nil
	for _, r := range rows {
		f.Status(ctx, r)
	}
	if n := nftCalls(*calls, "list counters"); n != len(rows) {
		t.Errorf("row by row: %d counter reads, wanted %d", n, len(rows))
	}
	var _ recon.ListStatusSource = f
}

// A table whose counters can't be read still answers every row, as a row alone does, and the counts
// are left out and listed as unreadable, not shown as 0. The control is a table that reads.
func TestStatusRowsWithUnreadableCounters(t *testing.T) {
	f, e, _ := listingRig(t, 3, 4, 0)
	f.fakeNft = func(string, []string) (string, error) { return "", fmt.Errorf("nft: no table") }
	rows := e.Rows(fwschema.RulePath)
	got := f.StatusRows(context.Background(), fwschema.RulePath, rows)
	for i, r := range rows {
		want, _ := f.Status(context.Background(), r)
		if got[i].Err != nil || !reflect.DeepEqual(got[i].Status, want) {
			t.Errorf("row %d: %v %v", i, got[i].Status, got[i].Err)
		}
		for _, k := range []string{"packets", "bytes", "limit-untracked"} {
			if v, has := got[i].Status[k]; has {
				t.Errorf("row %d: %s is shown as %v with the counters unreadable", i, k, v)
			}
		}
		un, _ := got[i].Status["unreadable"].([]string)
		joined := strings.Join(un, ";")
		if !strings.Contains(joined, "packets: ") || !strings.Contains(joined, "limit-untracked: ") {
			t.Errorf("row %d: unreadable says %v", i, un)
		}
	}
	// The control: a table that reads shows the counts and lists nothing.
	f2, e2, _ := listingRig(t, 3, 4, 0)
	ok := f2.StatusRows(context.Background(), fwschema.RulePath, e2.Rows(fwschema.RulePath))
	un, _ := ok[0].Status["unreadable"].([]string)
	if _, has := ok[0].Status["packets"]; !has || len(un) != 0 {
		t.Errorf("a readable table: %v", ok[0].Status)
	}
}

// FW_MEASURE=1: a listing of rules and policies, a row at a time and as a listing, with each nft
// run costing perCall (a process start; the lab's figure is in the results note).
func TestMeasureFirewallStatusListing(t *testing.T) {
	if os.Getenv("FW_MEASURE") == "" {
		t.Skip("a measurement; FW_MEASURE=1")
	}
	f, e, _ := listingRig(t, 20, 1000, 0)
	for _, path := range []string{fwschema.RulePath, fwschema.PolicyPath} {
		rows := e.Rows(path)
		ctx := context.Background()
		t0 := time.Now()
		for _, r := range rows {
			f.Status(ctx, r)
		}
		each := time.Since(t0)
		t0 = time.Now()
		f.StatusRows(ctx, path, rows)
		t.Logf("%s, %d rows, nft free: a row at a time %v, one listing %v", path, len(rows), each, time.Since(t0))
	}
}

// A listing of timeout policies runs the firewall's whole read once, not once for each row. The
// fake nft counts the table reads: 8 rows alone cost 8 reads of the table, the listing 1, and each row's
// answer is the one it gives alone.
func TestTimeoutListingReadsTheTableOnce(t *testing.T) {
	var rows []map[string]any
	for i := 0; i < 8; i++ {
		rows = append(rows, map[string]any{"name": fmt.Sprintf("tp%d", i), "protocol": []string{"tcp", "udp"}[i%2]})
	}
	e := effectiveOf(t, map[string][]map[string]any{fwschema.TimeoutPath: rows})
	f, err := New(Options{Root: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	var calls []string
	f.fakeNft = func(_ string, args []string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return `{"nftables":[]}`, nil
	}
	rs := e.Rows(fwschema.TimeoutPath)
	if len(rs) != 8 {
		t.Fatalf("%d rows", len(rs))
	}
	ctx := context.Background()
	got := f.StatusRows(ctx, fwschema.TimeoutPath, rs)
	listing := nftCalls(calls, "list table")
	calls = nil
	for i, r := range rs {
		want, err := f.Status(ctx, r)
		if err != nil || got[i].Err != nil {
			t.Fatalf("row %d: %v %v", i, err, got[i].Err)
		}
		if !reflect.DeepEqual(want, got[i].Status) {
			t.Errorf("row %d: listing %v, alone %v", i, got[i].Status, want)
		}
	}
	alone := nftCalls(calls, "list table")
	t.Logf("table reads: %d for the listing, %d for the rows one at a time", listing, alone)
	if listing == 0 || alone != 8*listing {
		t.Errorf("the listing made %d table reads and 8 rows alone %d, want the second to be 8 times the first", listing, alone)
	}
}

// A policy row with the counters unreadable leaves each count out and says why, as a rule's row does:
// a 0 for default-hits or untracked-drop reads as "nothing was denied here".
func TestPolicyStatusWithUnreadableCounters(t *testing.T) {
	counts := []string{"packets", "bytes", "default-hits", "stateless-miss", "untracked-drop", "log-lines", "log-suppressed", "source-connection-limit-refused", "source-connection-rate-untracked"}
	f, e, _ := listingRig(t, 3, 1, 0)
	f.fakeNft = func(string, []string) (string, error) { return "", fmt.Errorf("nft: no table") }
	rows := e.Rows(fwschema.PolicyPath)
	if len(rows) == 0 {
		t.Fatal("the rig has no policy rows")
	}
	got := f.StatusRows(context.Background(), fwschema.PolicyPath, rows)
	for i := range rows {
		for _, k := range counts {
			if v, has := got[i].Status[k]; has {
				t.Errorf("row %d: %s is shown as %v with the counters unreadable", i, k, v)
			}
		}
		un, _ := got[i].Status["unreadable"].([]string)
		if j := strings.Join(un, ";"); !strings.Contains(j, "default-hits: ") || !strings.Contains(j, "untracked-drop: ") {
			t.Errorf("row %d: unreadable says %v", i, un)
		}
	}
	// Control: a table that reads shows them all.
	f2, e2, _ := listingRig(t, 3, 1, 0)
	ok := f2.StatusRows(context.Background(), fwschema.PolicyPath, e2.Rows(fwschema.PolicyPath))
	for _, k := range counts {
		if _, has := ok[0].Status[k]; !has {
			t.Errorf("a readable table leaves out %s: %v", k, ok[0].Status)
		}
	}
}

package fw

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sync"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// What a listing of pairs (the zone matrix, the policy list's status) shares beyond the counters: each rule's
// pairs worked out once, and the pairs' live sets read in as few nft runs as the kernel allows (A-4548). The
// matrix used to run nft for each set of every pair with a source limit, 160 runs on the reference topology,
// most for sets the kernel doesn't have, and to work out every rule's pairs again for each of the Z^2 pairs.

// pairCounts is a pair's enabled rules and those of them with an address, alias or interface match.
type pairCounts struct{ rules, excepts int }

// exceptFields are what makes a rule an exception within its pair, in the matrix's count.
var exceptFields = []string{"src-address", "dst-address", "src-alias", "dst-alias", "in-interface", "out-interface"}

// pairRuleCounts is each pair's counts, from one pass over the rules: a rule counts once in each pair it is in
// (RowPairs names a pair once).
func pairRuleCounts(c *schema.Config) map[fwschema.Pair]pairCounts {
	out := map[fwschema.Pair]pairCounts{}
	for _, r := range c.Rows(fwschema.RulePath) {
		// raw-disabled: the config here is the held view (Effective.HeldConfig) on every compile and status path
		if r.Get("disabled").Bool() {
			continue
		}
		except := slices.ContainsFunc(exceptFields, func(n string) bool { return !r.Get(n).IsZero() })
		for _, p := range fwschema.RowPairs(c, r) {
			pc := out[p]
			pc.rules++
			if except {
				pc.excepts++
			}
			out[p] = pc
		}
	}
	return out
}

func (l *fwListing) pairCounts(c *schema.Config, p fwschema.Pair) pairCounts {
	if l.countsFor != c {
		l.counts, l.countsFor = pairRuleCounts(c), c
	}
	return l.counts[p]
}

// errNoSet is what nft says of a set the table doesn't have; entriesFrom and the over-sets' reader take it as
// none, as they take nft's own answer.
var errNoSet = errors.New("Error: No such file or directory")

type setText struct {
	text string
	err  error
}

// loadedSets is the names of the sets the kernel's table has, from one terse listing (no elements, so a large
// alias set costs nothing). ok is false when it couldn't be read: each set is then asked for on its own, as
// before.
func (l *fwListing) loadedSets(ctx context.Context) (map[string]bool, bool) {
	if !l.loadedRead {
		l.loadedRead = true
		text, err := l.s.run(ctx, "", "-j", "-t", "list", "sets", "table", nft.Family, nft.Table)
		if err == nil {
			var doc struct {
				Nftables []struct {
					Set *struct {
						Name  string `json:"name"`
						Table string `json:"table"`
					} `json:"set"`
				} `json:"nftables"`
			}
			if json.Unmarshal([]byte(text), &doc) == nil {
				l.loaded = map[string]bool{}
				for _, it := range doc.Nftables {
					if it.Set != nil {
						l.loaded[it.Set.Name] = true
					}
				}
			}
		}
	}
	return l.loaded, l.loaded != nil
}

// listSet is `nft -j list set` of one set of the firewall's table: read already by prefetch, none when the
// table doesn't have it, or read now.
func (l *fwListing) listSet(ctx context.Context, name string) (string, error) {
	if l.sets != nil {
		if st, ok := l.sets[name]; ok {
			return st.text, st.err
		}
	}
	if loaded, ok := l.loadedSets(ctx); ok && !loaded[name] {
		return "", errNoSet
	}
	return l.s.run(ctx, "", "-j", "list", "set", nft.Family, nft.Table, name)
}

// setEntries is Firewall.setEntries through the listing.
func (l *fwListing) setEntries(ctx context.Context, name string) (int, error) {
	text, err := l.listSet(ctx, name)
	return entriesFrom(text, err, name)
}

// prefetchSets reads the sets that the pairs will ask for and the table has, a few nft runs at a time: each
// run is a process start, which is most of what one costs.
func (l *fwListing) prefetchSets(ctx context.Context, names []string) {
	loaded, ok := l.loadedSets(ctx)
	if !ok {
		return
	}
	var want []string
	for _, n := range names {
		if loaded[n] && !slices.Contains(want, n) {
			want = append(want, n)
		}
	}
	if l.sets == nil {
		l.sets = map[string]setText{}
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, n := range want {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			text, err := l.s.run(ctx, "", "-j", "list", "set", nft.Family, nft.Table, n)
			mu.Lock()
			l.sets[n] = setText{text, err}
			mu.Unlock()
		}()
	}
	wg.Wait()
}

// pairSets is every live set a pair's status reads: the per-source log budget's, and the source limit's and
// rate's, with the sets of who is over, each family it is on.
func pairSets(c *schema.Config, p fwschema.Pair) []string {
	var out []string
	if row, explicit := fwschema.PolicyRow(c, p); explicit {
		if per := nft.SourceBudget(fwschema.Get(&fwschema.Policy, row, "log-default-per-source").Str()); per != "" {
			out = append(out, nft.SourceBudgetSet(p, per, 4), nft.SourceBudgetSet(p, per, 6))
		}
	}
	lim, rate := fwschema.PairConnLimit(c, p), fwschema.PairConnRate(c, p)
	for _, fam := range []int{4, 6} {
		if lim.On(fam) {
			out = append(out, nft.ConnLimitSet(p, lim, fam), nft.ConnLimitOverSet(p, fam))
		}
		if rate.ConnLimit.On(fam) {
			out = append(out, nft.ConnRateSet(p, rate, fam), nft.ConnRateOverSet(p, fam))
		}
	}
	return out
}

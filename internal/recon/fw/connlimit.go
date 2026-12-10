package fw

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
)

// connLimitStatus is a pair's per-source connection limit (A-821): what's compiled, what it refused,
// how many sources it counts, and who's over now.
func (s *Firewall) connLimitStatus(ctx context.Context, ls *fwListing, c *schema.Config, p fwschema.Pair, counters map[string][2]uint64, out map[string]any) {
	l := fwschema.PairConnLimit(c, p)
	out["source-connection-limit-effective"] = l.String()
	s.sourceStatus(ctx, ls, p, l, "source-connection-limit", func(fam int) string { return nft.ConnLimitSet(p, l, fam) }, nft.ConnLimitOverSet, counters, out)
}

// connRateStatus is the same for a pair's per-source new-connection rate (A-835).
func (s *Firewall) connRateStatus(ctx context.Context, ls *fwListing, c *schema.Config, p fwschema.Pair, counters map[string][2]uint64, out map[string]any) {
	r := fwschema.PairConnRate(c, p)
	out["source-connection-rate-effective"] = r.String()
	s.sourceStatus(ctx, ls, p, r.ConnLimit, "source-connection-rate", func(fam int) string { return nft.ConnRateSet(p, r, fam) }, nft.ConnRateOverSet, counters, out)
}

// sourceStatus reads a count's or a rate's counters, its sets' sizes, and who's over. The sets are read
// through the listing, which reads them once and not at all where the table doesn't have them (A-4548).
func (s *Firewall) sourceStatus(ctx context.Context, ls *fwListing, p fwschema.Pair, l fwschema.ConnLimit, kind string, set func(int) string, overSet func(fwschema.Pair, int) string, counters map[string][2]uint64, out map[string]any) {
	out[kind+"-refused"] = counters[nft.PairCounter(p, kind)][0]
	out[kind+"-untracked"] = counters[nft.PairCounter(p, kind+"-untracked")][0]
	sources := 0
	var srcErr error
	over := []string{}
	for _, fam := range []int{4, 6} {
		if !l.On(fam) {
			continue
		}
		n, err := ls.setEntries(ctx, set(fam))
		sources, srcErr = sources+n, errors.Join(srcErr, err)
		text, err := ls.listSet(ctx, overSet(p, fam))
		switch {
		case err == nil:
			over = append(over, overSources(text, nft.ConnLimitOverTimeout, prefixSuffix(fam, l.Prefix(fam)))...)
		case !strings.Contains(err.Error(), "No such file"):
			putCount(out, kind+"-over", 0, err)
		}
	}
	putCount(out, kind+"-sources", sources, srcErr)
	out[kind+"-over"] = over
}

// overSources reads a set of sources refused, each with a counter and the time left of its timeout,
// as "<source>: <n> refused, last <s>s ago", the most refused first.
func overSources(text string, timeout int, suffix string) []string {
	var doc struct {
		Nftables []struct {
			Set *struct {
				Elem []json.RawMessage `json:"elem"`
			} `json:"set"`
		} `json:"nftables"`
	}
	if json.Unmarshal([]byte(text), &doc) != nil {
		return nil
	}
	type src struct {
		addr    string
		packets uint64
		ago     int
	}
	var all []src
	for _, it := range doc.Nftables {
		if it.Set == nil {
			continue
		}
		for _, raw := range it.Set.Elem {
			var e struct {
				Elem struct {
					Val     any     `json:"val"`
					Expires float64 `json:"expires"`
					Counter struct {
						Packets uint64 `json:"packets"`
					} `json:"counter"`
				} `json:"elem"`
			}
			if json.Unmarshal(raw, &e) != nil {
				continue
			}
			addr, ok := e.Elem.Val.(string)
			if !ok {
				continue
			}
			all = append(all, src{addr, e.Elem.Counter.Packets, max(0, timeout-int(e.Elem.Expires+0.5))})
		}
	}
	sort.SliceStable(all, func(i, j int) bool { return all[i].packets > all[j].packets })
	out := make([]string, 0, len(all))
	for _, a := range all {
		out = append(out, fmt.Sprintf("%s%s: %d refused, last %ds ago", a.addr, suffix, a.packets, a.ago))
	}
	return out
}

// ruleConnLimitSources counts the sources a rule's connection-limit tracks, both families.
func (s *Firewall) ruleConnLimitSources(ctx context.Context, r schema.Row) (int, error) {
	return s.ruleLimitEntries(ctx, r.Get("connection-limit").Str(), func(fam int, v string) string { return nft.RuleConnLimitSet(r.ID, v, fam) })
}

// ruleDstLimitKeys counts the keys a rule's dst-limit tracks, both families.
func (s *Firewall) ruleDstLimitKeys(ctx context.Context, r schema.Row) (int, error) {
	return s.ruleLimitEntries(ctx, r.Get("dst-limit").Str(), func(fam int, v string) string { return nft.RuleDstLimitSet(r.ID, v, fam) })
}

func (s *Firewall) ruleLimitEntries(ctx context.Context, v string, set func(int, string) string) (int, error) {
	if v == "" {
		return 0, nil
	}
	n := 0
	var err error
	for _, fam := range []int{4, 6} {
		k, e := s.setEntries(ctx, set(fam, v))
		n, err = n+k, errors.Join(err, e)
	}
	return n, err
}

// prefixSuffix is "/<bits>" where a source is a prefix, and "" where it's one address.
func prefixSuffix(fam, bits int) string {
	if bits >= map[int]int{4: 32, 6: 128}[fam] {
		return ""
	}
	return fmt.Sprintf("/%d", bits)
}

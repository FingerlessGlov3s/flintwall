package fw

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/compile/nft"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
)

func hashText(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// SetEnv gives the firewall its way to the engine, for what runs outside an action.
func (s *Firewall) SetEnv(env *recon.ActionEnv) {
	s.mu.Lock()
	s.env = env
	s.mu.Unlock()
}

func (s *Firewall) environment(ctx context.Context) *recon.ActionEnv {
	if env := recon.ActionEnvFrom(ctx); env != nil {
		return env
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.env
}

// ActionPaths implements recon.ActionSource.
func (s *Firewall) ActionPaths() []string {
	return []string{fwschema.ZonePath, fwschema.PolicyPath, fwschema.RulePath, fwschema.NATPath, fwschema.ManglePath, fwschema.AliasPath, fwschema.EntryPath,
		fwschema.DBPath, fwschema.ServicePath, fwschema.ConnPath, fwschema.LogPath, fwschema.SetPath, fwschema.SimPath, fwschema.TracePath, fwschema.CTPath}
}

// target is what a compile action compiles: running, or a candidate.
func (s *Firewall) target(ctx context.Context, args map[string]any) (*schema.Effective, error) {
	env := s.environment(ctx)
	if env == nil {
		return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	if id, _ := args["candidate"].(string); id != "" {
		return env.Candidate(id)
	}
	return env.Running(), nil
}

func (s *Firewall) compileFor(ctx context.Context, args map[string]any) (*schema.Effective, *Desired, error) {
	e, err := s.target(ctx, args)
	if err != nil {
		return nil, nil, err
	}
	d, err := s.Compile(e)
	if err != nil {
		return nil, nil, err
	}
	return e, d, nil
}

// check is `nft -c` on the whole table: a compile view says whether it would load.
func (s *Firewall) check(ctx context.Context, d *Desired) string {
	if err := s.checkTable(ctx, d); err != nil {
		return err.Error()
	}
	return "ok"
}

func linesTagged(d *Desired, match func(tag string) bool) []string {
	var out []string
	for _, ch := range d.Out.Chains {
		for _, r := range ch.Rules {
			if len(r.Folded) > 0 {
				// A rule map (A-769): a rule's own line in it, as it stands for that line
				for _, f := range r.Folded {
					if match(f.Tag) {
						out = append(out, ch.Name+": "+f.Text+" (one of a rule map's lines)")
					}
				}
				continue
			}
			if match(r.Tag) {
				out = append(out, ch.Name+": "+r.Text)
			}
		}
	}
	return out
}

func strArg(args map[string]any, k string) string {
	if v, ok := args[k].(string); ok {
		return v
	}
	if v, ok := args[k]; ok && v != nil {
		return fmt.Sprint(v)
	}
	return ""
}

func intArg(args map[string]any, k string, def int) int {
	switch v := args[k].(type) {
	case json.Number:
		n, _ := v.Int64()
		return int(n)
	case float64:
		return int(v)
	case int:
		return v
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func boolArg(args map[string]any, k string) bool {
	switch v := args[k].(type) {
	case bool:
		return v
	case string:
		return v == "yes" || v == "true"
	}
	return false
}

func durArg(args map[string]any, k string, def time.Duration) time.Duration {
	if v := strArg(args, k); v != "" {
		if d, err := schema.ParseDuration(v); err == nil {
			return time.Duration(d)
		}
	}
	return def
}

// Action implements recon.ActionSource.
func (s *Firewall) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	if path == fwschema.CTPath && name == "reload-helper" {
		return s.reloadHelper(ctx, args)
	}
	switch name {
	case "compile":
		return s.actionCompile(ctx, path, row, selector, args)
	case "reset-counters":
		return s.actionReset(ctx, path, row, args)
	}
	switch path {
	case fwschema.PolicyPath:
		if name == "matrix" {
			return s.matrix(ctx, args)
		}
	case fwschema.NATPath:
		if name == "purge-connections" {
			return s.purgeNAT(ctx, row, args)
		}
	case fwschema.AliasPath:
		return s.aliasAction(ctx, name, row, args)
	case fwschema.EntryPath:
		return s.entryAction(ctx, name, row, args)
	case fwschema.DBPath:
		return s.dbAction(ctx, name, args)
	case fwschema.ServicePath:
		return s.serviceAction(ctx, name, row, selector, args)
	case fwschema.ConnPath:
		return s.connAction(ctx, name, args)
	case fwschema.LogPath:
		return s.logAction(name, args)
	case fwschema.SetPath:
		return s.settingsAction(ctx, name, args)
	case fwschema.SimPath:
		return s.simulate(ctx, args)
	case fwschema.TracePath:
		return s.trace(ctx, args)
	}
	return nil, recon.ErrNoAction
}

func (s *Firewall) actionCompile(ctx context.Context, path string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	e, d, err := s.compileFor(ctx, args)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"check": s.check(ctx, d)}
	switch path {
	case fwschema.SetPath:
		out["text"] = d.Text
	case fwschema.ZonePath:
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs a zone")
		}
		z := row.Get("name").Str()
		for i := range d.Out.Sets {
			if d.Out.Sets[i].Name == "z_"+z {
				out["set"] = fmt.Sprintf("%s %s { %s elements = { %s } }", d.Out.Sets[i].Kind(), d.Out.Sets[i].Name, d.Out.Sets[i].Decl(), strings.Join(d.Out.Sets[i].Elements, ", "))
			}
		}
		out["dispatch"] = linesTagged(d, func(t string) bool { return t == "implicit:dispatch" })
	case fwschema.PolicyPath:
		from, to := strArg(args, "from"), strArg(args, "to")
		if row != nil {
			names := fwschema.ZoneNames(e.Config)
			word := func(v string) string {
				if n, ok := names[v]; ok {
					return n
				}
				return v
			}
			from, to = word(row.Get("from").Str()), word(row.Get("to").Str())
		}
		ch := d.Out.Chain(nft.PairChain(fwschema.Pair{From: from, To: to}))
		if ch == nil {
			return nil, recon.BadArg("from", "E-FW-65", "no such pair")
		}
		var rules []string
		for _, r := range ch.Rules {
			rules = append(rules, r.Text)
		}
		out["chain"], out["rules"] = ch.Name, rules
		// The same lines as rows the web UI's rule list draws, implicit ones included, each with its counter's
		// values where the running table has that counter (A-4304).
		counters, cerr := s.counterValues(ctx)
		out["rows"] = pairRows(ch, counters, cerr, &s.hits)
		if cerr != nil {
			out["counters-unreadable"] = cerr.Error()
		}
	case fwschema.RulePath, fwschema.NATPath, fwschema.ManglePath:
		id := selector
		if row != nil {
			id = row.ID
		}
		out["rules"] = linesTagged(d, func(t string) bool { return strings.Contains(t, ":"+id) })
	case fwschema.AliasPath:
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs an alias")
		}
		v4, v6 := s.Aliases.Contents(e.Config, row.Get("name").Str())
		out["sets"] = []string{"set l_" + row.Get("name").Str() + "_v4 { type ipv4_addr; flags interval; }", "set l_" + row.Get("name").Str() + "_v6 { type ipv6_addr; flags interval; }"}
		out["count-v4"], out["count-v6"] = len(v4), len(v6)
	case fwschema.ServicePath:
		n := selector
		if row != nil {
			n = row.Get("name").Str()
		}
		flat, ok := fwschema.FlattenService(e.Config, n)
		if !ok {
			return nil, recon.Refused("E-FW-66", "no such service")
		}
		els := []string{}
		set := "svc_" + n
		for _, p := range flat.Ports {
			if flat.HasSrc() {
				src := p.Src
				if src == "" {
					src = fwschema.AnyPort
				}
				els = append(els, p.Proto+" . "+p.Port+" . "+src)
			} else {
				els = append(els, p.Proto+" . "+p.Port)
			}
		}
		if flat.HasSrc() {
			set = "svcs_" + n
		}
		out["set"] = set
		out["elements"] = els
		out["protocols"], out["icmp"] = flat.Protos, flat.ICMP
	case fwschema.HelperPath:
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs a helper")
		}
		h, ok := fwschema.HelperRow(e.Config, row.Get("name").Str())
		if !ok {
			return nil, recon.Refused("E-FW-66", "no such helper")
		}
		objs, users := []string{}, []string{}
		for _, o := range nft.HelperObjectsFor(h) {
			objs = append(objs, "ct helper "+o.Name+" "+o.Body)
			for _, ch := range d.Out.Chains {
				for _, r := range ch.Rules {
					if strings.Contains(r.Text, `ct helper set "`+o.Name+`"`) {
						users = append(users, ch.Name+": "+r.Text)
					}
				}
			}
		}
		out["objects"], out["rules"] = objs, users
	case fwschema.TimeoutPath:
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs a timeout policy")
		}
		pol, ok := fwschema.TimeoutPolicy(e.Config, row.Get("name").Str())
		if !ok {
			return nil, recon.Refused("E-FW-66", "no such timeout policy")
		}
		o := nft.TimeoutObjectFor(e.Config, pol)
		out["object"] = "ct timeout " + o.Name + " " + o.Body
		users := []string{}
		for _, ch := range d.Out.Chains {
			for _, r := range ch.Rules {
				if strings.Contains(r.Text, `ct timeout set "`+o.Name+`"`) {
					users = append(users, ch.Name+": "+r.Text)
				}
			}
		}
		out["rules"] = users
	}
	return out, nil
}

// counterRef finds the first named counter in a compiled line: the one that counts the packets reaching it.
var counterRef = regexp.MustCompile(`counter name "([^"]+)"`)

// pairRows is a pair's chain as rows, in the order the kernel runs them: each line's tag, its kind (implicit,
// rule or other), the rule's id and the part of the rule it is (raw, record, log-budget and so on) for a rule's
// line, the line's text, and its counter's packets and bytes when the counter could be read. A counter that could
// not be read is left out, never given as 0 (A-4304). A rule map's lines are given one by one, as the compile
// view says them.
func pairRows(ch *nft.Chain, counters map[string][2]uint64, cerr error, hits *hitWatch) []map[string]any {
	out := []map[string]any{}
	add := func(r nft.Rule, folded bool) {
		row := map[string]any{"tag": r.Tag, "text": r.Text}
		switch {
		case strings.HasPrefix(r.Tag, "implicit:"):
			row["kind"] = "implicit"
		case strings.HasPrefix(r.Tag, "rule:"):
			row["kind"] = "rule"
			id, part, _ := strings.Cut(strings.TrimPrefix(r.Tag, "rule:"), ":")
			row["rule"] = id
			if part != "" {
				row["part"] = part
			}
		default:
			row["kind"] = "other"
		}
		if folded {
			row["folded"] = true
		}
		if m := counterRef.FindStringSubmatch(r.Text); m != nil {
			row["counter"] = m[1]
			if v, ok := counters[m[1]]; ok && cerr == nil {
				row["packets"], row["bytes"] = v[0], v[1]
				if hits != nil {
					hits.put(row, m[1], "")
				}
			}
		}
		out = append(out, row)
	}
	for _, r := range ch.Rules {
		if len(r.Folded) > 0 {
			for _, f := range r.Folded {
				add(f, true)
			}
			continue
		}
		add(r, false)
	}
	return out
}

func (s *Firewall) actionReset(ctx context.Context, path string, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	if row == nil {
		script := "reset counters table " + tableRef + "\n"
		// The arp table's counter too, when there is one (A-3110).
		if d := s.Running(); d != nil && d.Out != nil && d.Out.ARP != nil {
			script += "reset counters table " + nft.ARPTableRef + "\n"
		}
		if _, err := s.run(ctx, script, "-f", "-"); err != nil {
			return nil, err
		}
		return map[string]any{"reset": "all"}, nil
	}
	var names []string
	switch path {
	case fwschema.PolicyPath:
		d := s.Running()
		if d == nil {
			return nil, recon.Refused("E-FW-67", "nothing's loaded yet")
		}
		e := row.Effective()
		ns := fwschema.ZoneNames(e.Config)
		from, to := row.Get("from").Str(), row.Get("to").Str()
		if n, ok := ns[from]; ok {
			from = n
		}
		if n, ok := ns[to]; ok {
			to = n
		}
		prefix := nft.PairCounter(fwschema.Pair{From: from, To: to}, "")
		for _, c := range d.Out.Counters {
			if strings.HasPrefix(c, prefix) {
				names = append(names, c)
			}
		}
	default:
		names = []string{nft.RowCounter(row.ID)}
	}
	var script strings.Builder
	for _, n := range names {
		fmt.Fprintf(&script, "reset counter %s %s\n", tableRef, n)
	}
	if _, err := s.run(ctx, script.String(), "-f", "-"); err != nil {
		return nil, err
	}
	return map[string]any{"reset": names}, nil
}

// matrix is every ordered pair, explicit or not, and what's unzoned at the top.
func (s *Firewall) matrix(ctx context.Context, args map[string]any) (map[string]any, error) {
	e, d, err := s.compileFor(ctx, args)
	if err != nil {
		return nil, err
	}
	l := &fwListing{s: s}
	var pairs []map[string]any
	hc := e.HeldConfig()
	zones := fwschema.EnabledZones(hc)
	// The pairs' live sets, read before the pairs ask, a few at a time (A-4548).
	var sets []string
	for _, a := range zones {
		for _, b := range append(slices.Clone(zones), "self") {
			sets = append(sets, pairSets(hc, fwschema.Pair{From: a, To: b})...)
		}
		sets = append(sets, pairSets(hc, fwschema.Pair{From: "self", To: a})...)
	}
	l.prefetchSets(ctx, sets)
	for _, a := range zones {
		for _, b := range zones {
			pairs = append(pairs, s.pairRow(ctx, hc, fwschema.Pair{From: a, To: b}, d, l))
		}
		pairs = append(pairs, s.pairRow(ctx, hc, fwschema.Pair{From: a, To: "self"}, d, l), s.pairRow(ctx, hc, fwschema.Pair{From: "self", To: a}, d, l))
	}
	var all []string
	for _, f := range s.findings(e.Config) {
		all = append(all, f.Code+": "+f.Message)
	}
	return map[string]any{"pairs": pairs, "unzoned-interfaces": s.unzoned(e.Config, schemaha.VMACParents(schemaha.VMACs(e))), "lint-findings": all, "notes": d.Out.Notes}, nil
}

func (s *Firewall) purgeNAT(ctx context.Context, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	if row == nil {
		return nil, recon.BadArg("selector", "E-FW-64", "this needs a NAT rule")
	}
	e, err := s.target(ctx, args)
	if err != nil {
		return nil, err
	}
	ids, err := natPurgeIDs(s.Conns, e.Rows(fwschema.NATPath), row)
	if err != nil {
		return nil, err
	}
	// The join knows ids, and an id is 32 bits of a hash, so an entry is also asked to be one NAT
	// translated: a stranger sharing an id is not a connection the row translated.
	want := make(map[uint32]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	_, n, err := killWalk(func(c *Conn) bool { return want[c.ID] && (c.SrcNAT || c.DstNAT) })
	if err != nil {
		return nil, err
	}
	return map[string]any{"killed": n}, nil
}

// natPurgeIDs is the live connections a NAT row translated: by its name, and by its hairpin's, which the
// join holds under name:hairpin. The join holds names, not rows, and a NAT row's name isn't unique, so
// a row whose name another row has is refused rather than cutting both rows' connections.
func natPurgeIDs(c *ConnLog, rows []schema.EffRow, row *schema.EffRow) ([]uint32, error) {
	name := row.Get("name").Str()
	if name == "" {
		name = row.ID
	} else {
		for _, o := range rows {
			if o.ID != row.ID && o.Get("name").Str() == name {
				return nil, recon.Refused("E-FW-68", "another NAT rule is also called %s, and the connection table names rules, not rows, so this would end its connections too: give the rules different names, then purge", name)
			}
		}
	}
	return append(c.natJoined(name), c.natJoined(name+":hairpin")...), nil
}

func (s *Firewall) aliasAction(ctx context.Context, name string, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	switch name {
	case "lookup":
		return s.lookup(ctx, args)
	case "refresh":
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs an alias")
		}
		return s.refreshAlias(ctx, row, args)
	case "show-entries":
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs an alias")
		}
		v4, v6 := s.Aliases.Contents(row.Effective().Config, row.Get("name").Str())
		all := append(slices.Clone(v4), v6...)
		all = filterEntries(all, strArg(args, "filter"))
		offset := intArg(args, "offset", 0)
		limit := intArg(args, "limit", 1000)
		out := []string{}
		for i := offset; i < len(all) && len(out) < limit; i++ {
			out = append(out, all[i].Text())
		}
		return map[string]any{"total": len(all), "entries": out}, nil
	case "expand":
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs an alias")
		}
		return s.expandAlias(row.Effective().Config, row.Get("name").Str(), map[string]bool{}), nil
	}
	return nil, recon.ErrNoAction
}

// filterEntries is the entries a table's filter box leaves (A-4661): with an address, those that hold it; with any
// other text, those whose text holds it, as typed; with none, all. The total the answer gives is of these.
func filterEntries(all []nft.Range, f string) []nft.Range {
	f = strings.TrimSpace(f)
	if f == "" {
		return all
	}
	var out []nft.Range
	if a, err := netip.ParseAddr(f); err == nil {
		a = a.Unmap()
		for _, r := range all {
			if a.BitLen() == r.First.BitLen() && r.First.Compare(a) <= 0 && a.Compare(r.Last) <= 0 {
				out = append(out, r)
			}
		}
		return out
	}
	for _, r := range all {
		if strings.Contains(r.Text(), strings.ToLower(f)) {
			out = append(out, r)
		}
	}
	return out
}

func (s *Firewall) expandAlias(c *schema.Config, name string, seen map[string]bool) map[string]any {
	r, _ := aliasRow(c, name)
	v4, v6 := s.Aliases.Contents(c, name)
	out := map[string]any{"name": name, "type": r.Get("type").Str(), "count-v4": len(v4), "count-v6": len(v6)}
	if seen[name] {
		return out
	}
	seen[name] = true
	var kids []map[string]any
	for _, m := range r.Get("members").Items() {
		kids = append(kids, s.expandAlias(c, m.Str(), seen))
	}
	if len(kids) > 0 {
		out["members"] = kids
	}
	return out
}

func (s *Firewall) refreshAlias(ctx context.Context, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	r, _ := row.Effective().Config.Row(fwschema.AliasPath, row.ID)
	name := r.Get("name").Str()
	switch r.Get("type").Str() {
	case "url-refresh":
		s.Aliases.FetchNow(name)
		return map[string]any{"fetching": name}, nil
	case "url-import":
		cand := strArg(args, "candidate")
		if cand == "" {
			return nil, recon.BadArg("candidate", "E-FW-69", "url-import's result goes in a candidate, so this needs one")
		}
		env := s.environment(ctx)
		if env == nil || env.Stage == nil {
			return nil, recon.Unavailable("E-FW-70", "there's no way to reach a candidate from here")
		}
		auth, err := s.Aliases.feedAuth(r)
		if err != nil {
			return nil, err
		}
		body, _, _, _, err := fetchURL(ctx, r.Get("url").Str(), "", "", fwschema.Get(&fwschema.Alias, r, "allow-http").Bool(), auth)
		if err != nil {
			return nil, err
		}
		lines, bad := parseFeedLimit(body, int(fwschema.Get(&fwschema.Alias, r, "max-entries").Int()))
		if err := checkFeed(r, lines, bad, 0); err != nil {
			return nil, err
		}
		have := map[string]bool{}
		for _, e := range row.Effective().Config.Rows(fwschema.EntryPath) {
			if e.Get("alias").Str() == name {
				have[fwschema.NormalEntry(e.Get("address").Str())] = true
			}
		}
		added := 0
		for _, l := range lines {
			if have[fwschema.NormalEntry(l)] {
				continue
			}
			have[fwschema.NormalEntry(l)] = true
			if err := env.Stage(cand, fwschema.EntryPath, map[string]any{"alias": name, "address": l}); err != nil {
				return nil, err
			}
			added++
		}
		return map[string]any{"staged": added, "fetched": len(lines)}, nil
	}
	return nil, recon.Refused("E-FW-71", "only URL aliases refresh")
}

// lookup says which aliases an address is in, why, and what uses them. It searches every alias,
// loaded or not, from running or a candidate.
func (s *Firewall) lookup(ctx context.Context, args map[string]any) (map[string]any, error) {
	addr, err := netip.ParseAddr(strArg(args, "address"))
	if err != nil {
		return nil, recon.BadArg("address", "E-FW-72", "this needs an address")
	}
	addr = addr.Unmap()
	e, err := s.target(ctx, args)
	if err != nil {
		return nil, err
	}
	c := e.Config
	out := map[string]any{"address": addr.String()}
	for k, v := range s.Aliases.db.Info(addr) {
		if k != "address" {
			out[k] = v
		}
	}
	var hits []map[string]any
	var rules []map[string]any
	seenRule := map[string]bool{}
	for _, r := range c.Rows(fwschema.AliasPath) {
		name := r.Get("name").Str()
		v4, v6 := s.Aliases.Contents(c, name)
		list := v6
		if addr.Is4() {
			list = v4
		}
		if !nft.Contains(list, addr) {
			continue
		}
		hits = append(hits, map[string]any{"alias": name, "type": r.Get("type").Str(), "why": s.whyIn(c, r, addr, map[string]bool{})})
		for _, row := range c.Rows(fwschema.RulePath) {
			for _, f := range []string{"src-alias", "dst-alias"} {
				if strings.TrimPrefix(row.Get(f).Str(), "!") == name && !seenRule[row.ID] {
					seenRule[row.ID] = true
					pairs := fwschema.RowPairs(c, row)
					var ps []string
					for _, p := range pairs {
						ps = append(ps, p.From+" -> "+p.To)
					}
					rules = append(rules, map[string]any{"rule": ruleLabel(row), "pairs": ps, "action": fwschema.Get(&fwschema.Rule, row, "action").Str()})
				}
			}
		}
	}
	out["aliases"], out["rules"] = hits, rules
	return out, nil
}

func ruleLabel(r schema.Row) string {
	if n := r.Get("name").Str(); n != "" {
		return n
	}
	return r.ID
}

func (s *Firewall) whyIn(c *schema.Config, r schema.Row, addr netip.Addr, seen map[string]bool) string {
	name := r.Get("name").Str()
	switch r.Get("type").Str() {
	case "host", "network", "url-import":
		check := func(text string) bool {
			x, ok := nft.ParseRange(text)
			return ok && !addr.Less(x.First) && !x.Last.Less(addr)
		}
		for _, it := range r.Get("entries").Items() {
			if check(it.Str()) {
				return "entry " + it.Str()
			}
		}
		for _, e := range c.Rows(fwschema.EntryPath) {
			if e.Get("alias").Str() == name && check(e.Get("address").Str()) {
				return "entry " + e.Get("address").Str()
			}
		}
		for _, d := range s.Aliases.Dynamic(name) {
			if check(d.Address) {
				return "dynamic entry " + d.Address + " from " + d.Owner
			}
		}
		return "a hostname entry"
	case "url-refresh":
		f, _ := s.Aliases.Feed(name)
		if !f.LastSuccess.IsZero() {
			return "feed " + r.Get("url").Str() + ", fetched " + f.LastSuccess.UTC().Format(time.RFC3339)
		}
		return "feed " + r.Get("url").Str()
	case "geoip":
		return "country " + strings.Join(strs(r.Get("geoip-country").Items()), ",")
	case "bgp-asn":
		return "AS number " + r.Get("asn").String()
	case "dynamic-ipv6-host":
		return "host part on " + r.Get("interface").Str()
	case "nested":
		if seen[name] {
			return "nested"
		}
		seen[name] = true
		for _, m := range r.Get("members").Items() {
			v4, v6 := s.Aliases.Contents(c, m.Str())
			list := v6
			if addr.Is4() {
				list = v4
			}
			if nft.Contains(list, addr) {
				return "via " + m.Str()
			}
		}
	}
	return ""
}

func (s *Firewall) entryAction(ctx context.Context, name string, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	env := s.environment(ctx)
	if env == nil {
		return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	c := env.Running().Config
	alias, owner, addr := strArg(args, "alias"), strArg(args, "owner"), strArg(args, "address")
	norm := func() (string, error) {
		v, err := schema.AddrMatch.Normalize(addr)
		if err != nil {
			return "", recon.BadArg("address", "E-FW-72", "%v", err)
		}
		return v.Str(), nil
	}
	switch name {
	case "add-dynamic":
		ar, ok := aliasRow(c, alias)
		if !ok {
			return nil, recon.BadArg("alias", "E-FW-73", "there's no alias called %s", alias)
		}
		if t := ar.Get("type").Str(); t != "host" && t != "network" {
			return nil, recon.Refused("E-FW-74", "only host and network aliases take dynamic entries")
		}
		n, err := norm()
		if err != nil {
			return nil, err
		}
		s.Aliases.AddDynamic(alias, n, owner, durArg(args, "timeout", 0))
	case "remove-dynamic":
		n, err := norm()
		if err != nil {
			return nil, err
		}
		if err := s.Aliases.RemoveDynamic(alias, n, owner); err != nil {
			return nil, err
		}
	case "flush-owner":
		count := s.Aliases.FlushOwner(owner)
		if err := s.applyNow(ctx, "alias "+alias+"'s dynamic entries changed"); err != nil {
			return nil, err
		}
		return map[string]any{"removed": count}, nil
	case "resolve-now":
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs an entry")
		}
		s.Aliases.ResolveEntry(row.ID)
		return map[string]any{"resolving": row.Get("address").Str()}, nil
	default:
		return nil, recon.ErrNoAction
	}
	if err := s.applyNow(ctx, "alias "+alias+"'s dynamic entries changed"); err != nil {
		return nil, err
	}
	return map[string]any{"ok": true}, nil
}

// applyNow runs the engine's pass for a change that isn't a commit, before an action answers.
func (s *Firewall) applyNow(ctx context.Context, why string) error {
	env := s.environment(ctx)
	if env == nil || env.Reconcile == nil {
		return recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	return env.Reconcile(ctx, why)
}

func (s *Firewall) dbAction(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	env := s.environment(ctx)
	if env == nil {
		return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	c := env.Running().Config
	switch name {
	case "info":
		var out []map[string]any
		for _, a := range listArg(args, "addresses") {
			x, err := netip.ParseAddr(a)
			if err != nil {
				return nil, recon.BadArg("addresses", "E-FW-72", "%s isn't an address", a)
			}
			s.Aliases.db.load(c)
			out = append(out, s.Aliases.db.Info(x.Unmap()))
		}
		return map[string]any{"addresses": out, "attribution": Attribution}, nil
	case "update":
		if err := s.Aliases.db.updateNow(ctx, c); err != nil {
			return nil, err
		}
		s.Aliases.changed()
		return map[string]any{"ok": true}, env.Reconcile(ctx, "the IP database was updated")
	case "delete-data":
		if err := s.Aliases.db.DeleteData(c); err != nil {
			return nil, err
		}
		s.Aliases.changed()
		return map[string]any{"ok": true}, env.Reconcile(ctx, "the IP database was deleted")
	}
	return nil, recon.ErrNoAction
}

func listArg(args map[string]any, k string) []string {
	switch v := args[k].(type) {
	case []any:
		out := make([]string, len(v))
		for i, x := range v {
			out[i] = fmt.Sprint(x)
		}
		return out
	case []string:
		return v
	case string:
		return strings.Split(v, ",")
	}
	return nil
}

func (s *Firewall) serviceAction(ctx context.Context, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	env := s.environment(ctx)
	switch name {
	case "builtins":
		var out []map[string]any
		for _, b := range fwschema.Builtins {
			out = append(out, map[string]any{"name": b.Name, "protocol": b.Protos, "dst-port": b.Ports, "icmp-type": b.ICMP, "members": b.Members})
		}
		return map[string]any{"services": out}, nil
	case "copy":
		if env == nil || env.Stage == nil {
			return nil, recon.Unavailable("E-FW-70", "there's no way to reach a candidate from here")
		}
		from := strArg(args, "from")
		b, ok := fwschema.BuiltinByName(from)
		if !ok {
			return nil, recon.BadArg("from", "E-FW-75", "there's no built-in called %s", from)
		}
		fields := map[string]any{"name": strArg(args, "name")}
		for k, v := range map[string][]string{"protocol": b.Protos, "dst-port": b.Ports, "icmp-type": b.ICMP, "members": b.Members} {
			if len(v) > 0 {
				as := make([]any, len(v))
				for i, x := range v {
					as[i] = x
				}
				fields[k] = as
			}
		}
		if err := env.Stage(strArg(args, "candidate"), fwschema.ServicePath, fields); err != nil {
			return nil, err
		}
		return map[string]any{"ok": true}, nil
	case "set-ports":
		if row == nil {
			return nil, recon.BadArg("selector", "E-FW-64", "this needs a service")
		}
		r, _ := row.Effective().Config.Row(fwschema.ServicePath, row.ID)
		owner := strArg(args, "owner")
		if own := r.Get("owner").Str(); own == "" || own != owner {
			return nil, &schema.Problem{Severity: schema.SevError, Code: "E-FW-33", Path: fwschema.ServicePath, ID: row.ID, Rule: "owner", Message: "only this service's owner can change its ports"}
		}
		ports := listArg(args, "dst-port")
		for _, p := range ports {
			if lo, hi, ok := fwschema.PortRange(p); !ok || lo > hi {
				return nil, recon.BadArg("dst-port", "E-FW-76", "%s isn't a port or a range", p)
			}
		}
		s.Aliases.SetServicePorts(r.Get("name").Str(), owner, ports)
		out := map[string]any{"ports": ports}
		c := row.Effective().Config
		for _, p := range ports {
			lo, hi, _ := fwschema.PortRange(p)
			for _, n := range c.Rows(fwschema.NATPath) {
				for _, q := range n.Get("dst-port").Items() {
					if a, b, ok := fwschema.PortRange(strings.TrimPrefix(q.Str(), "!")); ok && a <= hi && lo <= b {
						out["warning"] = fmt.Sprintf("W-FW-20: port %s overlaps NAT rule %s", p, ruleLabel(n))
					}
				}
			}
		}
		if env == nil {
			return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
		}
		return out, env.Reconcile(ctx, "service "+r.Get("name").Str()+"'s ports were set by "+owner)
	}
	return nil, recon.ErrNoAction
}

// connFilters are what connMatches reads. Anything else asked of kill would match everything.
var connFilters = []string{"src-address", "dst-address", "reply-src-address", "reply-dst-address", "protocol", "src-port", "dst-port", "reply-src-port", "reply-dst-port", "tcp-state",
	"mark", "ct-zone", "from-zone", "to-zone", "connection-mark", "srcnat", "dstnat", "offload", "assured", "seen-reply", "min-age", "max-timeout", "src-service", "dst-service"}

func connQuery(args map[string]any) map[string]string {
	q := map[string]string{}
	for k, v := range args {
		if v != nil && fmt.Sprint(v) != "" {
			q[k] = fmt.Sprint(v)
		}
	}
	delete(q, "confirm")
	delete(q, "field")
	delete(q, "reset")
	return q
}

func (s *Firewall) connAction(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	q := connQuery(args)
	switch name {
	case "print":
		rows, err := s.connections(q)
		if err != nil {
			return nil, err
		}
		return map[string]any{"connections": rows}, nil
	case "watch":
		// By the record's sequence, as a connection's id isn't in any order, and a poll that's late
		// mustn't miss anything.
		wait := durArg(args, "wait", 0)
		since := uint64(intArg(args, "since", 0))
		deadline := s.o.Now().Add(wait)
		for {
			fresh := s.Conns.Records(Filter{Since: since})
			if len(fresh) > 0 || !s.o.Now().Before(deadline) {
				last := since
				if n := len(fresh); n > 0 {
					last = fresh[n-1].Sequence
				}
				return map[string]any{"records": fresh, "sequence": last}, nil
			}
			sleepCtx(ctx, 250*time.Millisecond)
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
	case "group-by":
		field := strArg(args, "field")
		type agg struct {
			Count, Bytes uint64
		}
		groups := map[string]*agg{}
		err := s.eachMatch(q, true, func(_ *Conn, r map[string]any) {
			k := fmt.Sprint(r[field])
			g := groups[k]
			if g == nil {
				g = &agg{}
				groups[k] = g
			}
			g.Count++
			g.Bytes += uint64(numeric(r["total-bytes"]))
		})
		if err != nil {
			return nil, err
		}
		var out []map[string]any
		for k, g := range groups {
			out = append(out, map[string]any{"value": k, "count": g.Count, "bytes": g.Bytes})
		}
		sort.Slice(out, func(i, j int) bool { return out[i]["bytes"].(uint64) > out[j]["bytes"].(uint64) })
		return map[string]any{"groups": out}, nil
	case "summary":
		return s.connSummary()
	case "kill":
		for k := range q {
			if !slices.Contains(connFilters, k) {
				return nil, recon.BadArg(k, "E-FW-77", "kill can't filter by %s, and it would have ended every connection", k)
			}
		}
		if len(q) == 0 {
			return nil, &schema.Problem{Severity: schema.SevError, Code: "E-FW-35", Path: fwschema.ConnPath, Rule: "no-match", Message: "kill needs a match. kill-all is the only unfiltered form"}
		}
		reset := boolArg(args, "reset")
		if !boolArg(args, "confirm") {
			if reset {
				// What a reset could end, of what would go, so the confirm can say (A-4423).
				n, tcp := 0, 0
				err := s.eachMatch(q, false, func(x *Conn, _ map[string]any) {
					n++
					if resetClass(x) == "" {
						tcp++
					}
				})
				if err != nil {
					return nil, err
				}
				return map[string]any{"would-kill": n, "would-reset": min(tcp, resetMax)}, nil
			}
			n, err := s.countMatching(q)
			if err != nil {
				return nil, err
			}
			return map[string]any{"would-kill": n}, nil
		}
		if reset {
			match, err := s.matcher(q)
			if err != nil {
				return nil, err
			}
			return s.killReset(ctx, match)
		}
		_, n, err := s.endMatching(q)
		if err != nil {
			return nil, err
		}
		return map[string]any{"killed": n}, nil
	case "kill-all":
		if !boolArg(args, "confirm") {
			return map[string]any{"warning": "this disrupts every NAT flow. Say confirm=yes"}, nil
		}
		return map[string]any{"ok": true}, flushConnections()
	case "purge-zone":
		qq := map[string]string{}
		if v := strArg(args, "from-zone"); v != "" {
			qq["from-zone"] = v
		}
		if v := strArg(args, "to-zone"); v != "" {
			qq["to-zone"] = v
		}
		if len(qq) == 0 {
			return nil, &schema.Problem{Severity: schema.SevError, Code: "E-FW-35", Path: fwschema.ConnPath, Rule: "no-match", Message: "purge-zone needs a zone"}
		}
		matched, n, err := s.endMatching(qq)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"killed": n, "matched": matched}
		if matched == 0 {
			out["warning"] = "W-FW-25: no connection has these zones recorded"
		}
		return out, nil
	}
	return nil, recon.ErrNoAction
}

func intFromAny(v any) int64 { return int64(numeric(v)) }

func sleepCtx(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// matcher is the test of whether a connection is one the filter q names.
func (s *Firewall) matcher(q map[string]string) (func(*Conn) bool, error) {
	env := s.environment(context.Background())
	if env == nil {
		return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	c := env.Running().Config
	if err := checkConnFilter(q); err != nil {
		return nil, err
	}
	zones := s.zoneByNumber(c)
	byName := q["from-zone"] != "" || q["to-zone"] != "" || q["connection-mark"] != ""
	svcOK := s.serviceMatcher(c, q)
	return func(x *Conn) bool {
		var names map[string]any
		if byName {
			names = s.connNames(zones, *x)
		}
		return connMatches(names, *x, q) && svcOK(*x)
	}, nil
}

// eachMatch walks the live table and hands fn each connection the filter q matches, with its row
// when withRow is set. Nothing is kept here, so a table of millions costs time, not memory (A-817).
func (s *Firewall) eachMatch(q map[string]string, withRow bool, fn func(x *Conn, row map[string]any)) error {
	match, err := s.matcher(q)
	if err != nil {
		return err
	}
	c := s.environment(context.Background()).Running().Config
	zones := s.zoneByNumber(c)
	svc := serviceIndex()
	joins := s.Conns.Joins()
	now := s.o.Now()
	acct := connAccounting()
	_, err = connWalk(func(x *Conn) bool {
		if !match(x) {
			return true
		}
		var row map[string]any
		if withRow {
			row = s.connRow(c, zones, svc, joins, *x, nil, now, acct)
		}
		fn(x, row)
		return true
	})
	return err
}

// countMatching is how many connections q matches, counted as the walk goes.
func (s *Firewall) countMatching(q map[string]string) (int, error) {
	n := 0
	err := s.eachMatch(q, false, func(*Conn, map[string]any) { n++ })
	return n, err
}

// endMatching ends the connections q matches, in the walk that finds them: each is deleted by its
// own tuples, so an id another entry shares ends nothing else, and none is held but a batch's
// It says how many matched and how many went.
func (s *Firewall) endMatching(q map[string]string) (matched, killed int, err error) {
	match, err := s.matcher(q)
	if err != nil {
		return 0, 0, err
	}
	return killWalk(match)
}

// connSummary counts the whole table by protocol, state and pair, walking it rather than holding it.
func (s *Firewall) connSummary() (map[string]any, error) {
	env := s.environment(context.Background())
	if env == nil {
		return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
	}
	zones := s.zoneByNumber(env.Running().Config)
	total := 0
	protos, states, pairs := map[string]int{}, map[string]int{}, map[string]int{}
	err := s.eachMatch(map[string]string{}, false, func(x *Conn, _ map[string]any) {
		total++
		protos[x.Protocol]++
		states[x.TCPState]++
		n := s.connNames(zones, *x)
		pairs[fmt.Sprintf("%v>%v", n["from-zone"], n["to-zone"])]++
	})
	if err != nil {
		return nil, err
	}
	return map[string]any{"total": total, "maximum": sysctlInt("nf_conntrack_max"), "by-protocol": protos, "by-state": states, "by-pair": pairs}, nil
}

func (s *Firewall) logAction(name string, args map[string]any) (map[string]any, error) {
	switch name {
	case "print":
		return map[string]any{"records": recordMaps(s.Conns.Records(Filter{
			Since: uint64(intArg(args, "since", 0)), Src: strArg(args, "src"), Dst: strArg(args, "dst"), Rule: strArg(args, "rule"),
			Event: strArg(args, "event"), From: strArg(args, "from-zone"), To: strArg(args, "to-zone"), Limit: intArg(args, "limit", 1000),
		}))}, nil
	case "stats":
		return s.Conns.Stats(), nil
	case "export":
		recs := s.Conns.Records(Filter{Since: uint64(intArg(args, "since", 0))})
		info := map[string]any{"count": len(recs)}
		if strArg(args, "format") == "csv" {
			return map[string]any{"file": recon.BytesFile("connection-log.csv", "text/csv", []byte(recordsCSV(recs)), info)}, nil
		}
		j, err := json.MarshalIndent(recordMaps(recs), "", "  ")
		if err != nil {
			return nil, err
		}
		return map[string]any{"file": recon.BytesFile("connection-log.json", "application/json", append(j, 10), info)}, nil
	}
	return nil, recon.ErrNoAction
}

func recordsCSV(recs []Record) string {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"sequence", "time", "event", "from-zone", "to-zone", "rule", "src-nat-rule", "dst-nat-rule", "nat", "protocol", "in-interface", "out-interface", "src", "dst", "translated-src", "translated-dst", "src-country", "src-as", "src-org", "dst-country", "dst-as", "dst-org", "verdict", "mangle", "count"})
	for _, r := range recs {
		_ = w.Write([]string{strconv.FormatUint(r.Sequence, 10), r.Time, r.Event, r.FromZone, r.ToZone, r.Rule, r.SrcNATRule, r.DstNATRule, r.NAT, r.Protocol, r.InInterface, r.OutInterface, r.Src, r.Dst, r.NewSrc, r.NewDst, r.SrcCountry, r.SrcAS, r.SrcOrg, r.DstCountry, r.DstAS, r.DstOrg, r.Verdict, strings.Join(r.Mangle, "; "), strconv.Itoa(r.Count)})
	}
	w.Flush()
	return b.String()
}

func (s *Firewall) settingsAction(ctx context.Context, name string, args map[string]any) (map[string]any, error) {
	switch name {
	case "show-running":
		// Terse: no set's contents, as nft over a large set costs hundreds of MiB (the memory spike).
		text, err := s.run(ctx, "", "-t", "list", "table", nft.Family, nft.Table)
		if err != nil {
			return nil, err
		}
		return map[string]any{"text": text}, nil
	case "flush-flowtable":
		// Only the offloaded entries are read (A-816)
		n, err := endOffloaded(offloadEnd{Every: true})
		if err != nil {
			return nil, err
		}
		return map[string]any{"ended": n}, nil
	case "recent-log":
		if s.o.RecentLog != nil {
			lines, err := s.o.RecentLog(ctx, uint64(intArg(args, "since", 0)), intArg(args, "limit", 100))
			if err != nil {
				return nil, err
			}
			return map[string]any{"lines": lines}, nil
		}
		return map[string]any{"lines": s.Conns.RecentLog(uint64(intArg(args, "since", 0)), intArg(args, "limit", 100))}, nil
	}
	return nil, recon.ErrNoAction
}

// traceMatch is the packet filter of a trace's rules: the address, protocol and port, each parsed and
// written back in its canonical form, as the script goes to nft as root and none of the text given is
// written into it.
func traceMatch(args map[string]any) (string, error) {
	match := ""
	fam6, fam4 := false, false
	for _, k := range []struct{ arg, word string }{{"src", "saddr"}, {"dst", "daddr"}} {
		v := strings.TrimSpace(strArg(args, k.arg))
		if v == "" {
			continue
		}
		var addr netip.Addr
		var text string
		if p, err := netip.ParsePrefix(v); err == nil {
			p = p.Masked()
			if p.Addr().Is4In6() && p.Bits() >= 96 {
				p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
			}
			addr, text = p.Addr(), p.String()
		} else if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
			a = a.Unmap()
			addr, text = a, a.String()
		} else {
			return "", recon.BadArg(k.arg, "E-FW-78", "%s is %q, which is not an address or a prefix", k.arg, v)
		}
		fam := "ip6"
		if addr.Is4() {
			fam = "ip"
			fam4 = true
		} else {
			fam6 = true
		}
		match += fam + " " + k.word + " " + text + " "
	}
	if v := strArg(args, "proto"); v != "" {
		if !fwschema.KnownProto(v) {
			return "", recon.BadArg("proto", "E-FW-79", "there's no protocol called %s", v)
		}
		// As the compiler writes it: some names go as numbers, and icmp is ipv6-icmp beside an IPv6
		// address (and either, with no address to say).
		switch {
		case v == "icmp" && fam6 && !fam4:
			v = "ipv6-icmp"
		case v == "icmp" && !fam4:
			match += "meta l4proto { icmp, ipv6-icmp } "
			v = ""
		default:
			v = nft.L4Proto(v)
		}
		if v != "" {
			match += "meta l4proto " + v + " "
		}
	}
	if p := intArg(args, "dport", 0); p != 0 {
		match += fmt.Sprintf("th dport %d ", p)
	}
	return match, nil
}

// trace runs nft's trace for a limited time. Its one rule sets the trace bit, in a table of its
// own, so what's being traced isn't touched, and the table goes when it's done.
func (s *Firewall) trace(ctx context.Context, args map[string]any) (map[string]any, error) {
	// The table has a fixed name, so a second trace would delete the first one's.
	if !s.tracing.CompareAndSwap(false, true) {
		return nil, recon.Refused("E-FW-80", "a trace is already running, and a second would remove its table; try again when it has ended")
	}
	defer s.tracing.Store(false)
	match, err := traceMatch(args)
	if err != nil {
		return nil, err
	}
	// A service is alternatives, so it's a line each. Its ports are written out, as this table is
	// apart from the firewall's and has none of its sets.
	alts := []string{""}
	if name := strArg(args, "dst-service"); name != "" {
		if strArg(args, "proto") != "" || intArg(args, "dport", 0) != 0 {
			return nil, recon.BadArg("dst-service", "E-FW-81", "a service says its own protocols and ports, so proto and dport can't be given with it")
		}
		env := s.environment(ctx)
		if env == nil {
			return nil, recon.Unavailable("E-FW-63", "the firewall isn't running yet")
		}
		var err error
		if alts, err = serviceTraceMatches(env.Running().Config, name, s.Aliases.PortsIn(env.Running().Config)); err != nil {
			return nil, err
		}
	}
	var rules []string
	for _, a := range alts {
		rules = append(rules, match+a+"meta nftrace set 1")
	}
	body := ""
	for _, hook := range []struct{ name, hook string }{{"pre", "prerouting"}, {"out", "output"}} {
		body += fmt.Sprintf("\tchain %s { type filter hook %s priority -450;\n", hook.name, hook.hook)
		for _, l := range rules {
			body += "\t\t" + l + "\n"
		}
		body += "\t}\n"
	}
	script := "add table inet " + traceTable + "\ndelete table inet " + traceTable + "\ntable inet " + traceTable + " {\n" + body + "}\n"
	dur := durArg(args, "duration", 5*time.Second)
	limit := intArg(args, "max-lines", 1000)
	tctx, cancel := context.WithTimeout(ctx, dur)
	defer cancel()
	cmd := exec.CommandContext(tctx, s.o.Nft, "monitor", "trace")
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	// It stops at max-lines as it reads, so a busy box can't fill memory for the length of a trace.
	var lines []string
	truncated := false
	read := make(chan struct{})
	go func() {
		defer close(read)
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 1<<16), 1<<20)
		for sc.Scan() {
			if len(lines) >= limit {
				truncated = true
				cancel()
				break
			}
			lines = append(lines, sc.Text())
		}
		_, _ = io.Copy(io.Discard, out)
	}()
	sleepCtx(ctx, 100*time.Millisecond)
	if _, err := s.run(ctx, script, "-f", "-"); err != nil {
		cancel()
		<-read
		_ = cmd.Wait()
		return nil, err
	}
	defer func() {
		cleanup, c2 := context.WithTimeout(context.Background(), 5*time.Second)
		defer c2()
		_, _ = s.run(cleanup, "delete table inet "+traceTable+"\n", "-f", "-")
	}()
	<-read
	// Being stopped, at the time asked for or at max-lines, is how this ends. Anything else isn't.
	if err := cmd.Wait(); err != nil && tctx.Err() == nil {
		return nil, fmt.Errorf("nft monitor: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	if lines == nil {
		lines = []string{}
	}
	return map[string]any{"lines": lines, "truncated": truncated}, nil
}

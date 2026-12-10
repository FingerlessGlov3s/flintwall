package bird

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/bird/conf"
	"flintwall.org/flintwall/internal/bird/ctl"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/routing"
)

// A filter test (A-355) runs the candidate's own generated filters in a second BIRD, started for the
// test with no kernel protocol and no sessions, as the unprivileged user, and fed each peer's routes
// as they arrived: the running BIRD's import table for that peer (BGP's Adj-RIB-In, kept because
// import-table is on), written out as static routes carrying the same path, origin, MED, local
// preference and communities. A pipe from that table to an empty one applies the peer's import
// filter, so what BIRD accepts, rejects and changes is BIRD's own answer, not a reimplementation of
// the filter language. The running BIRD isn't touched.
//
// What is not carried over, and said so in the result: AS paths with sets or confederation segments
// (a static route can only prepend single AS numbers), and BGP attributes a filter can't see or
// change here (aggregator, originator, cluster list). The next hop is kept as the route's gateway.

// maxTestRoutes is the most routes of one peer and family a test takes. More is said, not hidden.
const maxTestRoutes = 500000

// The bounds on a filter test, which any reader may run (A-3939): one at a time (testing), at most
// maxTestRoutesTotal routes over every peer and family, so the second BIRD holds at most about one full
// table and not every peer's, and filterTestTimeout for the whole test, after which it stops and its BIRD
// is killed. Variables so a test can make them small.
var (
	maxTestRoutesTotal = 1000000
	filterTestTimeout  = 10 * time.Minute
)

// testRoute is one received route as the test sees it: the static route that stands for it, and the
// attributes its result is compared on.
type testRoute struct {
	prefix string
	line   string   // the static route
	canon  []string // sorted "name: value", for comparing
	gw     string
}

var (
	reAS       = regexp.MustCompile(`^\d+$`)
	reParen    = regexp.MustCompile(`\([^)]*\)`)
	reVia      = regexp.MustCompile(`^via (\S+) on (\S+)`)
	reCount    = regexp.MustCompile(`^(\d+) of (\d+) routes`)
	reROA      = regexp.MustCompile(`^(\S+)-(\d+)\s+AS(\d+)`)
	ignoredTag = map[string]bool{"preference": true, "source": true, "from": true, "Internal route handling values": true, "next-hop": true,
		"bgp_next_hop": true, "krt_metric": true}
	// carried are the attributes written into the static route, by their BIRD names.
	carried = map[string]bool{"bgp_path": true, "bgp_origin": true, "bgp_med": true, "bgp_local_pref": true, "bgp_community": true,
		"bgp_large_community": true, "bgp_ext_community": true, "bgp_otc": true}
)

// staticFor turns a received route into the static route that stands for it. The second result says
// why it can't, and the third lists attributes it leaves out.
func staticFor(r ctl.Route, fam int) (testRoute, string, []string) {
	var stmts []string
	var left []string
	canon := []string{}
	for k, v := range r.Attrs {
		if ignoredTag[k] || v == "" {
			continue
		}
		canon = append(canon, k+": "+v)
		if !carried[k] {
			left = append(left, k)
			continue
		}
		switch k {
		case "bgp_path":
			stmts = append(stmts, "bgp_path = +empty+;")
			f := strings.Fields(v)
			for _, as := range f {
				if !reAS.MatchString(as) {
					return testRoute{}, "its AS path has a set or a confederation segment", nil
				}
			}
			for i := len(f) - 1; i >= 0; i-- {
				stmts = append(stmts, "bgp_path.prepend("+f[i]+");")
			}
		case "bgp_origin":
			switch v {
			case "IGP", "EGP":
				stmts = append(stmts, "bgp_origin = ORIGIN_"+v+";")
			case "Incomplete":
				stmts = append(stmts, "bgp_origin = ORIGIN_INCOMPLETE;")
			default:
				return testRoute{}, "its origin is " + v, nil
			}
		case "bgp_med", "bgp_local_pref", "bgp_otc":
			if _, err := strconv.ParseUint(v, 10, 32); err != nil {
				return testRoute{}, k + " is " + v, nil
			}
			stmts = append(stmts, k+" = "+v+";")
		case "bgp_community", "bgp_large_community", "bgp_ext_community":
			for _, c := range reParen.FindAllString(v, -1) {
				stmts = append(stmts, k+".add("+c+");")
			}
		}
	}
	sort.Strings(canon)
	sort.Strings(left)
	tr := testRoute{prefix: r.Prefix, canon: canon}
	hop := "blackhole"
	// The BGP next hop a chain's match-next-hop tests, when it is one address.
	nh := ""
	// An IPv6 route's next hop is the global address and the link-local one beside it ("2001:db8::1 fe80::1"),
	// which is how every IPv6 peer on a link sends it; a filter's bgp_next_hop reads the first. With none
	// written, BIRD fails a match-next-hop on the test route and the route reads as rejected whatever
	// address the chain names (A-3839: found in the lab, IPv6).
	if f := strings.Fields(r.Attrs["bgp_next_hop"]); len(f) > 0 && len(f) <= 2 {
		if a, err := netip.ParseAddr(f[0]); err == nil && a.Is4() == (fam == 4) && !(len(f) == 2 && a.IsLinkLocalUnicast()) {
			nh = "bgp_next_hop = " + a.String() + ";"
		}
	}
	if m := reVia.FindStringSubmatch(r.Attrs["next-hop"]); m != nil {
		a, err := netip.ParseAddr(m[1])
		if err == nil && a.Is4() == (fam == 4) {
			hop = "via " + m[1] + "%lo onlink"
			tr.gw = m[1]
		} else {
			left = append(left, "next hop of the other family")
		}
	}
	if nh != "" {
		stmts = append(stmts, nh)
	}
	tr.line = fmt.Sprintf("\troute %s %s { %s };\n", r.Prefix, hop, strings.Join(stmts, " "))
	// A route's gateway is part of what a chain may change.
	if tr.gw != "" {
		tr.canon = append(tr.canon, "gateway: "+tr.gw)
		sort.Strings(tr.canon)
	}
	return tr, "", left
}

// canonOf is an accepted route's attributes, in the same form staticFor makes.
func canonOf(r ctl.Route) []string {
	out := []string{}
	for k, v := range r.Attrs {
		if ignoredTag[k] || v == "" { // an empty list (BIRD prints bgp_community: after a filter touched it) is no attribute
			continue
		}
		out = append(out, k+": "+v)
	}
	if m := reVia.FindStringSubmatch(r.Attrs["next-hop"]); m != nil {
		out = append(out, "gateway: "+m[1])
	}
	sort.Strings(out)
	return out
}

// sumOf is a route's attributes as a number, to tell whether a filter changed them.
func sumOf(canon []string) uint64 {
	h := fnv.New64a()
	for _, c := range canon {
		h.Write([]byte(c))
		h.Write([]byte{0})
	}
	return h.Sum64()
}

// diffAttrs says what changed between two sets of attributes, as "name: before -> after".
func diffAttrs(before, after []string) []string {
	m := func(l []string) map[string]string {
		o := map[string]string{}
		for _, s := range l {
			k, v, _ := strings.Cut(s, ": ")
			o[k] = v
		}
		return o
	}
	b, a := m(before), m(after)
	var out []string
	for k, v := range b {
		if av, ok := a[k]; !ok {
			out = append(out, k+": "+v+" -> unset")
		} else if av != v {
			out = append(out, k+": "+v+" -> "+av)
		}
	}
	for k, v := range a {
		if _, ok := b[k]; !ok {
			out = append(out, k+": unset -> "+v)
		}
	}
	sort.Strings(out)
	return out
}

// input is what the generator reads, for the running config or a candidate.
func (s *Subsystem) input(e *schema.Effective) conf.Input {
	in := conf.Input{E: e, ROSocket: s.roPath()}
	if s.o.ChecksDown != nil {
		in.ChecksDown = s.o.ChecksDown(e)
	}
	if s.o.PeerLinkLocal != nil {
		in.PeerLinkLocal = s.o.PeerLinkLocal()
	}
	if s.o.AutoSource != nil {
		s.mu.Lock()
		prev := s.autoApplied
		s.mu.Unlock()
		// The kernel's answer, or, when it has none now (the route is gone), what was applied: a route that comes and
		// goes does not rewrite the session's source and restart it.
		in.AutoSource = func(n netip.Addr) netip.Addr {
			if a := s.o.AutoSource(n); a.IsValid() {
				return a
			}
			a, _ := netip.ParseAddr(prev[n.String()])
			return a
		}
	}
	if s.o.LinkLocals != nil {
		in.LinkLocals = s.o.LinkLocals()
	}
	if s.o.AliasPrefixes != nil {
		in.AliasPrefixes = func(n string) []string { return s.o.AliasPrefixes(e.Config, n) }
	}
	if s.o.Standby != nil {
		in.Standby = s.o.Standby()
	}
	s.mu.Lock()
	in.GracefulShutdown = s.gshut
	s.mu.Unlock()
	return in
}

// peerFams are the families a peer has an import filter for in the generated filters.
func peerFams(filters, name string) []int {
	var out []int
	for _, fam := range []int{4, 6} {
		if strings.Contains(filters, fmt.Sprintf("filter %s_in%d {", name, fam)) {
			out = append(out, fam)
		}
	}
	return out
}

// copyROAs writes the running BIRD's ROAs of one family to a file of static route lines as they arrive, and says how
// many. What was read before an error is kept: the caller warns that the set may be partial.
func (s *Subsystem) copyROAs(ctx context.Context, fam int, path string) (int, error) {
	f, err := safefs.Create(path, 0o644, -1, -1)
	if err != nil {
		return 0, err
	}
	w := bufio.NewWriter(f)
	n := 0
	cmd := fmt.Sprintf("show route table fw_roa%d", fam)
	each := func(l ctl.Line) error {
		if m := reROA.FindStringSubmatch(l.Text); m != nil && m[1] != "" {
			n++
			_, err := fmt.Fprintf(w, "\troute %s max %s as %s;\n", m[1], m[2], m[3])
			return err
		}
		return nil
	}
	var rerr error
	if st, ok := s.o.Ctl.(ctl.Streamer); ok {
		rerr = st.Stream(ctx, cmd, each)
	} else if rep, err := s.o.Ctl.Do(ctx, cmd); err != nil {
		rerr = err
	} else {
		for _, l := range rep {
			if rerr = each(l); rerr != nil {
				break
			}
		}
	}
	if err := w.Flush(); rerr == nil {
		rerr = err
	}
	if err := f.Close(); rerr == nil {
		rerr = err
	}
	return n, rerr
}

// streamRoutes reads a command's routes one at a time, from a connection that can stream, or all at
// once from one that can't.
func streamRoutes(ctx context.Context, c ctl.Conn, cmd string, fn func(ctl.Route) error) error {
	var p ctl.RouteParser
	if st, ok := c.(ctl.Streamer); ok {
		err := st.Stream(ctx, cmd, func(l ctl.Line) error {
			if r := p.Feed(l); r != nil {
				return fn(*r)
			}
			return nil
		})
		if err != nil {
			return err
		}
	} else {
		rep, err := c.Do(ctx, cmd)
		if err != nil {
			return err
		}
		for _, l := range rep {
			if r := p.Feed(l); r != nil {
				if err := fn(*r); err != nil {
					return err
				}
			}
		}
	}
	if r := p.Flush(); r != nil {
		return fn(*r)
	}
	return nil
}

var errTooMany = errors.New("enough")

// peerTest is one peer's, one family's, routes and result.
//
// A route is written to the test's file as it is read, and only a prefix and a sum of its attributes
// are kept to compare the result with: about 860 bytes a route held whole, 500,000 routes
// for each peer and family, against some 80 bytes now.
type peerTest struct {
	name, id, proto string
	fam             int
	sums            map[string]uint64
	order           []string
	file            string // the test BIRD's file of this peer's routes
	dups            int
	cut             bool
	skipped         map[string]int // reason to count
	left            map[string]int // attribute to count
	note            string
}

// filterTest is /routing/filter test.
func (s *Subsystem) filterTest(ctx context.Context, args map[string]any) (out map[string]any, err error) {
	parent := ctx
	defer func() {
		if err != nil && parent.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
			out, err = nil, recon.Refused("E-BIRD-4", "the filter test was stopped after %s, the most one may take: test one peer or a prefix", filterTestTimeout)
		}
	}()
	return s.filterTestRun(ctx, args)
}

func (s *Subsystem) filterTestRun(ctx context.Context, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.Running == nil {
		return nil, errors.New("the test needs the engine's config, and this call has none")
	}
	str := func(k string) string { v, _ := args[k].(string); return v }
	examples := 10
	switch v := args["examples"].(type) {
	case int:
		examples = v
	case int64:
		examples = int(v)
	case float64:
		examples = int(v)
	}
	var prefix netip.Prefix
	if p := str("prefix"); p != "" {
		var err error
		if prefix, err = netip.ParsePrefix(p); err != nil {
			return nil, recon.BadArg("prefix", "E-BIRD-3", "prefix %q is not a prefix", p)
		}
	}
	var e *schema.Effective
	which := "the running config"
	if c := str("candidate"); c != "" {
		var err error
		if e, err = env.Candidate(c); err != nil {
			return nil, recon.BadArg("candidate", "E-BIRD-3", "%v", err)
		}
		which = "candidate " + c
	} else {
		e = env.Running()
	}
	out := conf.Generate(s.input(e))
	if len(out.Errors) > 0 {
		return nil, recon.Refused("E-BIRD-4", "the config for %s doesn't compile: %v", which, errors.Join(out.Errors...))
	}
	if !out.Needed {
		return nil, recon.Refused("E-BIRD-4", "nothing in %s needs BIRD, so it has no filters to test", which)
	}
	if s.o.Proc.PID() == 0 {
		return nil, recon.Unavailable("E-BIRD-1", "BIRD isn't running, so there are no received routes to test with")
	}
	// The peers to test, by name or id.
	var names []string
	for n, o := range out.Names {
		if o.Path == routing.BGPPeerPath && (str("peer") == "" || o.Name == str("peer") || o.ID == str("peer")) {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		if str("peer") != "" {
			return nil, recon.BadArg("peer", "E-BIRD-3", "%s has no BGP peer %q", which, str("peer"))
		}
		return nil, recon.Refused("E-BIRD-4", "%s has no BGP peers, so no filter has routes to run on", which)
	}
	// One test at a time: each holds a second BIRD and its routes, and two would hold them twice.
	if !s.testing.CompareAndSwap(false, true) {
		return nil, recon.Refused("E-BIRD-4", "a filter test is already running: wait for it to finish")
	}
	defer s.testing.Store(false)
	ctx, cancel := context.WithTimeout(ctx, filterTestTimeout)
	defer cancel()
	taken := 0
	// The throwaway config's directory: root's, mode 0755, beside BIRD's run directory, which BIRD's
	// user can read and not change; the test BIRD gets a directory of its own inside it for its socket
	// and pid file (A-1961). Each peer's routes are written into it as they are read.
	dir, err := s.testDir()
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	runDir := filepath.Join(dir, "run")
	if err := prepareRunDir(runDir, s.o.User); err != nil {
		return nil, err
	}
	var warnings []string
	var tests []*peerTest
	for _, n := range names {
		o := out.Names[n]
		for _, fam := range peerFams(out.Filters, n) {
			if prefix.IsValid() && prefix.Addr().Is4() != (fam == 4) {
				continue
			}
			t := &peerTest{name: o.Name, id: o.ID, proto: n, fam: fam, sums: map[string]uint64{}, skipped: map[string]int{}, left: map[string]int{}}
			cmd := "show route"
			if prefix.IsValid() {
				cmd += " in " + prefix.String()
			}
			cmd += fmt.Sprintf(" import table %s.ipv%d all", n, fam)
			var rf *os.File
			var rw *bufio.Writer
			err := streamRoutes(ctx, s.o.Ctl, cmd, func(r ctl.Route) error {
				if len(t.order) >= maxTestRoutes || taken >= maxTestRoutesTotal {
					t.cut = true
					return errTooMany
				}
				tr, why, left := staticFor(r, fam)
				if why != "" {
					t.skipped[why]++
					return nil
				}
				for _, a := range left {
					t.left[a]++
				}
				if _, dup := t.sums[r.Prefix]; dup {
					t.dups++ // the first is tested: BIRD refuses a prefix twice in one static protocol
					return nil
				}
				if rf == nil {
					t.file = fmt.Sprintf("routes%d.conf", len(tests))
					var err error
					if rf, err = safefs.Create(filepath.Join(dir, t.file), 0o644, -1, -1); err != nil {
						return err
					}
					rw = bufio.NewWriter(rf)
				}
				if _, err := rw.WriteString(tr.line); err != nil {
					return err
				}
				t.order = append(t.order, r.Prefix)
				taken++
				t.sums[r.Prefix] = sumOf(tr.canon)
				return nil
			})
			if rf != nil {
				if ferr := rw.Flush(); err == nil && ferr != nil {
					err = ferr
				}
				rf.Close()
			}
			var be *ctl.Err
			switch {
			case err == nil, errors.Is(err, errTooMany):
			case errors.As(err, &be):
				t.note = "BIRD has no import table for this peer yet (a peer new in this config, or import-table off): " + be.Text
			default:
				return nil, fmt.Errorf("reading %s's routes: %w", o.Name, err)
			}
			tests = append(tests, t)
		}
	}
	// The ROAs the running BIRD holds, for filters that check them.
	// Each family's ROAs are written to the test's file as the lines arrive: a full cache is more than a reply Do
	// holds (A-4103).
	roaFile := map[int]string{}
	if strings.Contains(out.Filters, "fw_roa") {
		for _, fam := range []int{4, 6} {
			file := fmt.Sprintf("roa%d.conf", fam)
			n, err := s.copyROAs(ctx, fam, filepath.Join(dir, file))
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("the filters check RPKI, and the ROAs for IPv%d can't be read (%v), so every route would be unknown, not valid or invalid", fam, err))
			}
			if n > 0 {
				roaFile[fam] = file
			}
		}
	}
	// The throwaway config: the generated filters, a table pair and a pipe for each peer and family.
	var b strings.Builder
	b.WriteString("# A filter test: the generated filters on a peer's received routes. Never the running config.\n")
	b.WriteString("router id 192.0.2.254;\ntimeformat route iso long;\ntimeformat protocol iso long;\nattribute int fw_tag;\nroa4 table fw_roa4;\nroa6 table fw_roa6;\nprotocol device {}\n")
	b.WriteString(out.Filters)
	for _, fam := range []int{4, 6} {
		file := roaFile[fam]
		if file == "" {
			continue
		}
		fmt.Fprintf(&b, "protocol static roa_s%d {\n\troa%d { table fw_roa%d; };\n\tinclude %q;\n}\n", fam, fam, fam, filepath.Join(dir, file))
	}
	for i, t := range tests {
		if len(t.order) == 0 {
			continue
		}
		fmt.Fprintf(&b, "ipv%d table in%d;\nipv%d table out%d;\n", t.fam, i, t.fam, i)
		fmt.Fprintf(&b, "protocol static src%d {\n\tipv%d { table in%d; };\n\tinclude %q;\n}\n", i, t.fam, i, filepath.Join(dir, t.file))
		fmt.Fprintf(&b, "protocol pipe pp%d {\n\ttable in%d;\n\tpeer table out%d;\n\texport filter %s_in%d;\n\timport none;\n}\n", i, i, i, t.proto, t.fam)
	}
	confPath := filepath.Join(dir, "test.conf")
	if err := safefs.WriteFile(confPath, []byte(b.String()), 0o644, -1, -1); err != nil {
		return nil, err
	}
	if err := s.o.Parse(ctx, confPath); err != nil {
		return nil, fmt.Errorf("BIRD refuses the test config: %w", err)
	}
	start := s.o.StartTest
	if start == nil {
		start = s.startTest
	}
	c, stop, err := start(ctx, runDir, confPath)
	if err != nil {
		return nil, err
	}
	defer stop()

	var res []map[string]any
	var total struct{ received, accepted, rejected, changed int }
	for i, t := range tests {
		r := map[string]any{"peer": t.name, "family": fmt.Sprintf("ipv%d", t.fam), "received": len(t.order)}
		skipped := 0
		for why, n := range t.skipped {
			skipped += n
			warnings = append(warnings, fmt.Sprintf("%s ipv%d: %d routes left out of the test, as %s", t.name, t.fam, n, why))
		}
		if len(t.left) > 0 {
			var l []string
			for a, n := range t.left {
				l = append(l, fmt.Sprintf("%s on %d", a, n))
			}
			sort.Strings(l)
			warnings = append(warnings, fmt.Sprintf("%s ipv%d: attributes a filter doesn't see in this test: %s", t.name, t.fam, strings.Join(l, ", ")))
		}
		if u := unseenMatches(out.Filters, fmt.Sprintf("%s_in%d", t.proto, t.fam)); len(u) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s ipv%d: the chain uses %s, which a route read back from the daemon doesn't carry as it does live, so its answer here can differ from the session's", t.name, t.fam, strings.Join(u, ", ")))
		}
		if t.cut {
			warnings = append(warnings, fmt.Sprintf("%s ipv%d: only the first %d routes were tested, as a test takes at most %d for a peer and %d in all", t.name, t.fam, len(t.order), maxTestRoutes, maxTestRoutesTotal))
		}
		if t.dups > 0 {
			warnings = append(warnings, fmt.Sprintf("%s ipv%d: %d prefixes arrived more than once (add-paths), and only the first of each is tested", t.name, t.fam, t.dups))
		}
		if t.note != "" {
			warnings = append(warnings, fmt.Sprintf("%s ipv%d: %s", t.name, t.fam, t.note))
		}
		r["left-out"] = skipped
		if len(t.order) == 0 {
			r["accepted"], r["rejected"], r["changed"] = 0, 0, 0
			res = append(res, r)
			continue
		}
		if err := waitLoaded(ctx, c, i, len(t.order)); err != nil {
			return nil, fmt.Errorf("%s ipv%d: %w", t.name, t.fam, err)
		}
		// Each accepted prefix leaves t.sums, so what is left is what was rejected.
		var acc, chg, rej []map[string]any
		var chgAfter [][]string
		accepted, changed := 0, 0
		err := streamRoutes(ctx, c, fmt.Sprintf("show route table out%d all", i), func(rt ctl.Route) error {
			before, ok := t.sums[rt.Prefix]
			if !ok {
				return nil
			}
			delete(t.sums, rt.Prefix)
			accepted++
			after := canonOf(rt)
			if sumOf(after) != before {
				changed++
				if len(chg) < examples {
					chg = append(chg, map[string]any{"prefix": rt.Prefix})
					chgAfter = append(chgAfter, after)
				}
			} else if len(acc) < examples {
				acc = append(acc, map[string]any{"prefix": rt.Prefix})
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%s ipv%d: reading the result: %w", t.name, t.fam, err)
		}
		// The attributes of the few examples are read again from the running BIRD, so that the test
		// never held every route's.
		orig := func(prefix string) []string {
			var canon []string
			streamRoutes(ctx, s.o.Ctl, fmt.Sprintf("show route %s import table %s.ipv%d all", prefix, t.proto, t.fam), func(r ctl.Route) error {
				if tr, why, _ := staticFor(r, t.fam); why == "" && r.Prefix == prefix && canon == nil {
					canon = tr.canon
				}
				return nil
			})
			return canon
		}
		for n, e := range chg {
			e["changes"] = diffAttrs(orig(e["prefix"].(string)), chgAfter[n])
		}
		for _, p := range t.order {
			if len(rej) >= examples {
				break
			}
			if _, left := t.sums[p]; left {
				rej = append(rej, map[string]any{"prefix": p, "attributes": strings.Join(orig(p), "; ")})
			}
		}
		r["accepted"], r["rejected"], r["changed"] = accepted, len(t.order)-accepted, changed
		if examples > 0 {
			r["accepted-examples"], r["rejected-examples"], r["changed-examples"] = acc, rej, chg
		}
		total.received += len(t.order)
		total.accepted += accepted
		total.rejected += len(t.order) - accepted
		total.changed += changed
		res = append(res, r)
	}
	slices.Sort(warnings)
	return map[string]any{"source": which, "evaluated-by": "BIRD " + birdVersion(ctx, c), "peers": res, "warnings": warnings,
		"received": total.received, "accepted": total.accepted, "rejected": total.rejected, "changed": total.changed}, nil
}

func birdVersion(ctx context.Context, c ctl.Conn) string {
	rep, err := c.Do(ctx, "show status")
	if err != nil {
		return "(unknown version)"
	}
	return ctl.ParseStatus(rep).Version
}

// waitLoaded waits until the test BIRD has read a peer's routes and the pipe has finished filtering
// them: the input table holds them all and the output stops changing.
func waitLoaded(ctx context.Context, c ctl.Conn, i, want int) error {
	count := func(t string) int {
		rep, err := c.Do(ctx, "show route table "+t+" count")
		if err != nil {
			return -1
		}
		for _, l := range rep {
			if m := reCount.FindStringSubmatch(l.Text); m != nil {
				n, _ := strconv.Atoi(m[1])
				return n
			}
		}
		return -1
	}
	deadline := time.Now().Add(2 * time.Minute)
	last, steady := -2, 0
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		in, out := count(fmt.Sprintf("in%d", i)), count(fmt.Sprintf("out%d", i))
		if in >= want && out == last {
			if steady++; steady >= 3 {
				return nil
			}
		} else {
			steady = 0
		}
		last = out
		time.Sleep(150 * time.Millisecond)
	}
	return errors.New("the test BIRD didn't finish loading the routes in two minutes")
}

// startTest runs the throwaway BIRD, as the unprivileged user BIRD runs as, on its own socket, and
// returns its control connection and the way to stop it. It is the process started here and no other
// that is stopped. dir is the test BIRD's own, for its socket and pid file; its output goes to a log
// root opens beside the config, a fresh file it is handed open.
func (s *Subsystem) startTest(ctx context.Context, dir, confPath string) (ctl.Conn, func(), error) {
	sock := filepath.Join(dir, "test.ctl")
	cmd := exec.Command(s.o.Bird, "-f", "-c", confPath, "-s", sock, "-P", filepath.Join(dir, "test.pid"), "-u", s.o.User, "-g", s.o.User)
	logPath := filepath.Join(filepath.Dir(confPath), "test.log")
	logf, _ := safefs.Create(logPath, 0o644, -1, -1)
	if logf != nil {
		cmd.Stdout, cmd.Stderr = logf, logf
	}
	if err := cmd.Start(); err != nil {
		return nil, nil, fmt.Errorf("starting the test BIRD: %w", err)
	}
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	stop := func() {
		cmd.Process.Kill()
		<-done
		if logf != nil {
			logf.Close()
		}
	}
	c := ctl.Socket{Path: sock}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			msg, _ := safefs.ReadTail(logPath, 64<<10)
			return nil, nil, fmt.Errorf("the test BIRD stopped at start: %s", strings.TrimSpace(string(msg)))
		default:
		}
		if _, err := c.Do(ctx, "show status"); err == nil {
			return c, stop, nil
		}
		if ctx.Err() != nil {
			stop()
			return nil, nil, ctx.Err()
		}
		time.Sleep(100 * time.Millisecond)
	}
	stop()
	return nil, nil, errors.New("the test BIRD didn't answer in 30 seconds")
}

// testDir makes a filter test's directory: root's, mode 0755 so BIRD's user can read the config,
// beside BIRD's run directory, in a directory only root can change.
func (s *Subsystem) testDir() (string, error) {
	parent := filepath.Dir(filepath.Clean(s.o.RunDir))
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return "", err
	}
	if err := safefs.SafeDir(parent); err != nil {
		return "", err
	}
	dir, err := os.MkdirTemp(parent, "bird-filter-test-")
	if err != nil {
		return "", err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// builtinTables are the kernel tables that have no row under /routing/table, by the name the
// schema gives them. BGP and OSPF use main by default.
var builtinTables = map[string]uint32{"main": 254, "local": 255, "default": 253}

// mrtDump is /routing/table mrt-dump: BIRD's own table dump of the table, for each family BIRD
// holds it in, to a file in the state dataset's mrt directory. Each table's file is written over by
// the next dump. The table is the row the action is run on, or, with no row, the built-in table the
// table argument names (main is the one BGP and OSPF use by default).
func (s *Subsystem) mrtDump(ctx context.Context, m Model, row *schema.EffRow, builtin string) (map[string]any, error) {
	if row != nil && builtin != "" {
		return nil, recon.BadArg("table", "E-BIRD-3", "give a table argument, or run the action on a table, not both")
	}
	if row == nil && builtin == "" {
		return nil, recon.BadArg("table", "E-BIRD-3", "this needs a table: run it on a table, or give table as main, local or default")
	}
	s.mu.Lock()
	e := s.lastE
	s.mu.Unlock()
	n := uint32(0)
	label := builtin
	if row != nil {
		label = row.Get("name").Str()
		if v := row.Get("table-id"); v.IsWord("auto") || v.IsZero() {
			if e != nil {
				if id, ok := e.ID(schema.PoolTable, row.ID); ok {
					n = id
				}
			}
		} else {
			n = uint32(v.Int())
		}
	} else {
		var ok bool
		if n, ok = builtinTables[builtin]; !ok {
			return nil, recon.BadArg("table", "E-BIRD-3", "%q is not a built-in table: main, local or default (a named table has its own action)", builtin)
		}
	}
	if n == 0 {
		return nil, recon.Refused("E-BIRD-4", "table %s has no number yet", label)
	}
	dir := filepath.Join(s.o.Dir, "mrt")
	if err := prepareRunDir(dir, s.o.User); err != nil {
		return nil, err
	}
	var files []map[string]any
	for _, fam := range []int{4, 6} {
		if _, held := m.Names[fmt.Sprintf("kernel%d_%d", fam, n)]; !held {
			continue
		}
		table := conf.TableName(n, fam)
		file := filepath.Join(dir, table+".mrt")
		os.Remove(file)
		if _, err := s.o.Ctl.Do(ctx, fmt.Sprintf("mrt dump table %s to %q", table, file)); err != nil {
			return nil, fmt.Errorf("BIRD's dump of %s: %w", table, err)
		}
		size, err := settledSize(ctx, file)
		if err != nil {
			return nil, fmt.Errorf("BIRD's dump of %s: %w", table, err)
		}
		files = append(files, map[string]any{"table": table, "family": fmt.Sprintf("ipv%d", fam), "file": file, "bytes": size})
	}
	if len(files) == 0 {
		return nil, recon.Refused("E-BIRD-4", "BIRD holds nothing for table %s: no BGP, OSPF or other dynamic route uses it, and the kernel's routes are read with show-routes", label)
	}
	return map[string]any{"files": files}, nil
}

// settledSize waits for a dump file to appear and stop growing: BIRD writes it after it answers.
func settledSize(ctx context.Context, file string) (int64, error) {
	deadline := time.Now().Add(60 * time.Second)
	last := int64(-1)
	steady := 0
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		if fi, err := os.Stat(file); err == nil {
			if fi.Size() == last && last > 0 {
				if steady++; steady >= 3 {
					return last, nil
				}
			} else {
				steady = 0
			}
			last = fi.Size()
		}
		time.Sleep(100 * time.Millisecond)
	}
	return 0, errors.New("no file appeared, or it kept growing, for a minute")
}

var (
	reFilterRef = regexp.MustCompile(`\bfc_[a-z0-9_]+`)
	// What a chain tests that the test's static route does not have as the live route does: the route's source
	// (match-protocol), the protocol it came from (match-peer) and its interface (match-interface).
	unseenTests = []struct {
		re   *regexp.Regexp
		name string
	}{
		{regexp.MustCompile(`\bsource ~ \[ RTS_`), "match-protocol"},
		{regexp.MustCompile(`\bproto = "`), "match-peer"},
		{regexp.MustCompile(`\bifname = "`), "match-interface"},
	}
)

// unseenMatches names the matches of the chains an import filter calls (and the chains those call) that a static
// route can't answer as the BGP route will on the live session.
func unseenMatches(filters, filter string) []string {
	body := func(head string) string {
		i := strings.Index(filters, head)
		if i < 0 {
			return ""
		}
		j := strings.Index(filters[i:], "\n}\n")
		if j < 0 {
			return filters[i:]
		}
		return filters[i : i+j]
	}
	seen := map[string]bool{}
	var texts []string
	var walk func(head string)
	walk = func(head string) {
		t := body(head)
		texts = append(texts, t)
		for _, ref := range reFilterRef.FindAllString(t, -1) {
			if !seen[ref] {
				seen[ref] = true
				walk("function " + ref + "(")
			}
		}
	}
	walk("filter " + filter + " {")
	var out []string
	for _, u := range unseenTests {
		for _, t := range texts {
			if u.re.MatchString(t) {
				out = append(out, u.name)
				break
			}
		}
	}
	return out
}

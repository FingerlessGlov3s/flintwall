package dns

import (
	"context"
	"crypto/tls"
	"encoding/csv"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	dnss "flintwall.org/flintwall/internal/schema/dns"
)

var pidRE = regexp.MustCompile(`\(pid (\d+)\)`)

// stats reads unbound-control stats_noreset: stats would zero the counters for everyone else.
func (s *Subsystem) stats(ctx context.Context) (map[string]float64, error) {
	out, err := s.control(ctx, nil, "stats_noreset")
	if err != nil {
		return nil, fmt.Errorf("stats_noreset: %v: %s", err, strings.TrimSpace(out))
	}
	m := map[string]float64{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok {
			continue
		}
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			m[k] = f
		}
	}
	return m, nil
}

// Upstream is one line of dump_infra: a server unbound has asked, for a zone.
type Upstream struct {
	Addr, Zone         string
	RTT, RTO, Timeouts int
	EDNS, Lame, DNSSEC string
}

// ParseInfra reads dump_infra. Its fields aren't documented, so a line that doesn't parse is kept
// as it is rather than dropped.
func ParseInfra(text string) []string {
	var out []string
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		// Fields are name and number, but for "lame", which heads the four lameness flags after it.
		kv := map[string]string{}
		var flags []string
		lame := false
		for i := 2; i < len(f); i++ {
			if f[i] == "lame" {
				lame = true
				continue
			}
			if i+1 < len(f) {
				if _, err := strconv.Atoi(f[i+1]); err == nil {
					if lame && f[i+1] != "0" {
						flags = append(flags, "lame for "+f[i])
					}
					if !lame {
						kv[f[i]] = f[i+1]
					}
					i++
					continue
				}
			}
			flags = append(flags, f[i])
		}
		if kv["rtt"] == "" {
			out = append(out, l)
			continue
		}
		t := 0
		for _, k := range []string{"tA", "tAAAA", "tother"} {
			n, _ := strconv.Atoi(kv[k])
			t += n
		}
		line := fmt.Sprintf("%s for %s: rtt %sms, rto %sms, %d timeouts, edns %s", f[0], f[1], kv["rtt"], kv["rto"], t, map[string]string{"0": "not known", "1": "known"}[kv["ednsknown"]])
		if len(flags) > 0 {
			line += ", " + strings.Join(flags, " ")
		}
		out = append(out, line)
	}
	return out
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	c := row.Effective().Config
	r, _ := c.Row(row.Path(), row.ID)
	switch row.Path() {
	case dnss.Path:
		return s.resolverStatus(ctx, c)
	case dnss.StaticPath:
		lines, zone := StaticLines(r, row.Effective())
		eff := false
		v := s.localView(ctx)
		if !r.Get("disabled").Bool() {
			if zone != "" {
				eff = v.hasZone(zone)
			} else {
				eff = v.hasOwner(r.Get("name").Str())
			}
		}
		cover := zone
		if cover == "" {
			cover = v.covering(r.Get("name").Str())
		}
		s.mu.Lock()
		shadows := shadowsOf(s.names, row.ID)
		s.mu.Unlock()
		return map[string]any{"effective": eff, "covering-zone": cover, "lines": lines, "shadows-leases": shadows, "reason": staticReason(r, row.Effective(), eff)}, nil
	case dnss.ForwardPath:
		z, _ := dnss.EffectiveZone(r.Get("zone").Str())
		out, _ := s.control(ctx, nil, "list_forwards")
		return map[string]any{"active": slices.Contains(forwardZones(out), fqdn(z)), "effective-zone": z, "nodefault-emitted": BuiltinCovering(z) != ""}, nil
	case dnss.BlocklistPath:
		return s.blocklistStatus(ctx, r), nil
	case dnss.ViewPath:
		return s.viewStatus(ctx, row), nil
	case dnss.AccessPath:
		return map[string]any{"expanded-prefixes": dnss.ExpandAccessWith(func(z string) []string { return dnss.ZonePrefixesEff(row.Effective(), z) }, c, r), "firewall-state": dnss.FirewallState(c, r)}, nil
	}
	return map[string]any{}, nil
}

// localViewFor is how long one read of unbound's local zones and data answers every row's status: a
// page of rows asks once, not once per row.
const localViewFor = 2 * time.Second

// localView is unbound's local zones and the owner names of its local data, as read at a moment.
type localView struct {
	at     time.Time
	last   string
	owners map[string]bool
	zones  map[string]bool // "name. type", lower case, single spaced
	list   []localZone
}

type localZone struct{ name, line string }

// localView reads list_local_zones and list_local_data (two process starts) unless a read of the same
// applied config is under localViewFor old. Whole names are kept, so a record for xa.example is not
// one for a.example.
func (s *Subsystem) localView(ctx context.Context) *localView {
	s.mu.Lock()
	cur := s.lview
	last := s.last
	s.mu.Unlock()
	now := s.o.Now()
	if cur != nil && cur.last == last && now.Sub(cur.at) < localViewFor && now.Sub(cur.at) >= 0 {
		return cur
	}
	v := &localView{at: now, last: last, owners: map[string]bool{}, zones: map[string]bool{}}
	if out, err := s.control(ctx, nil, "list_local_zones"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			f := strings.Fields(l)
			if len(f) != 2 {
				continue
			}
			name := strings.ToLower(strings.TrimSuffix(f[0], "."))
			v.zones[name+". "+strings.ToLower(f[1])] = true
			v.list = append(v.list, localZone{name: name, line: l})
		}
	}
	if out, err := s.control(ctx, nil, "list_local_data"); err == nil {
		for _, l := range strings.Split(out, "\n") {
			if f := strings.Fields(l); len(f) > 0 {
				v.owners[strings.ToLower(strings.TrimSuffix(f[0], "."))] = true
			}
		}
	}
	s.mu.Lock()
	s.lview = v
	s.mu.Unlock()
	return v
}

// hasZone says unbound lists that zone line ("name. type").
func (v *localView) hasZone(zone string) bool {
	f := strings.Fields(zone)
	if len(f) != 2 {
		return false
	}
	return v.zones[strings.ToLower(strings.TrimSuffix(f[0], "."))+". "+strings.ToLower(f[1])]
}

// hasOwner says unbound holds local data for exactly that name.
func (v *localView) hasOwner(name string) bool {
	return v.owners[strings.ToLower(strings.TrimSuffix(name, "."))]
}

// covering is the most specific local zone unbound lists that holds a name, with its type.
func (v *localView) covering(name string) string {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	best, bestLen := "", -1
	for _, z := range v.list {
		if (name == z.name || strings.HasSuffix(name, "."+z.name)) && len(z.name) > bestLen {
			best, bestLen = z.line, len(z.name)
		}
	}
	if best == "" {
		return "none: unbound makes a transparent zone"
	}
	return best
}

// processAlive says the resolver's process exists, by its pid file.
func (s *Subsystem) processAlive() bool {
	b, err := os.ReadFile(s.o.PID())
	if err != nil {
		return false
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	if pid <= 0 {
		return false
	}
	_, err = os.Stat(fmt.Sprintf("/proc/%d", pid))
	return err == nil
}

func (s *Subsystem) resolverStatus(ctx context.Context, c *schema.Config) (map[string]any, error) {
	// The counters are not in the map until unbound's statistics are read: a failed read is left out, never 0.
	st := map[string]any{"state": "stopped", "version": "", "last-reload": "", "recursion-time": "",
		"rcode-counts": []string{}, "query-type-counts": []string{}, "upstreams": []string{}, "insecure-domains": []string{}, "dynamic-servers": s.dynamicStatus(), "blocked": []string{}, "missing-listen-addresses": []string{}}
	for k, v := range s.encryptedStatus(ctx, c) {
		st[k] = v
	}
	s.mu.Lock()
	st["last-reload"] = s.last
	s.mu.Unlock()
	if dnss.Get(&dnss.Resolver, dnss.Settings(c), "disabled").Bool() {
		st["state"] = "disabled"
	} else if r := Render(c, s.o.Paths, s.o.Now(), Inputs{Dyn: s.dynamic()}); r.Waiting != "" {
		st["state"] = "waiting: " + r.Waiting
	} else if miss, ok := missingListen(r.Listen); ok && len(miss) > 0 {
		st["missing-listen-addresses"] = miss
	}
	out, err := s.control(ctx, nil, "status")
	if err != nil {
		// The status call failed: stopped only when the process is not there. A busy resolver that did not
		// answer in time is not a stopped one, and its state is left out.
		if st["state"] == "stopped" && s.processAlive() {
			delete(st, "state")
		}
		return st, nil
	}
	st["state"] = "running"
	if m := pidRE.FindStringSubmatch(out); m != nil {
		st["pid"], _ = strconv.Atoi(m[1])
	}
	for _, l := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(l, "version: "); ok {
			st["version"] = strings.TrimSpace(v)
		}
	}
	m, err := s.stats(ctx)
	if err != nil {
		return st, nil
	}
	n := func(k string) int64 { return int64(m[k]) }
	st["uptime"] = n("time.up")
	st["queries-total"] = n("total.num.queries")
	st["cache-hits"], st["cache-misses"] = n("total.num.cachehits"), n("total.num.cachemiss")
	if q := n("total.num.queries"); q > 0 {
		st["cache-hit-ratio"] = n("total.num.cachehits") * 100 / q
	}
	now := s.o.Now()
	s.mu.Lock()
	if s.prev != nil {
		if d := now.Sub(s.prevTime).Seconds(); d > 0 {
			st["queries-per-second"] = int64((m["total.num.queries"] - s.prev["total.num.queries"]) / d)
		}
	}
	s.prev, s.prevTime = m, now
	s.mu.Unlock()
	st["prefetches"], st["expired"] = n("total.num.prefetch"), n("total.num.expired")
	st["cache-used"] = n("mem.cache.message") + n("mem.cache.rrset")
	st["cache-entries"] = n("msg.cache.count") + n("rrset.cache.count")
	st["recursion-time"] = strconv.FormatFloat(m["total.recursion.time.median"], 'f', 6, 64)
	st["requests-current"], st["requests-exceeded"], st["requests-overwritten"] = n("total.requestlist.current.all"), n("total.requestlist.exceeded"), n("total.requestlist.overwritten")
	st["queries-tcp"], st["queries-tls"], st["queries-https"], st["queries-ipv6"] = n("num.query.tcp"), n("num.query.tls"), n("num.query.https"), n("num.query.ipv6")
	st["queries-tcp-out"], st["queries-udp-out"] = n("num.query.tcpout"), n("num.query.udpout")
	st["queries-edns"], st["queries-edns-do"] = n("num.query.edns.present"), n("num.query.edns.DO")
	st["dnssec-secure"], st["dnssec-bogus"] = n("num.answer.secure"), n("num.answer.bogus")
	st["ratelimited"] = n("num.query.ratelimited") + n("total.num.queries_ip_ratelimited")
	prefixed := func(p string) []string {
		var out []string
		for k, v := range m {
			if name, ok := strings.CutPrefix(k, p); ok && v > 0 {
				out = append(out, fmt.Sprintf("%s=%d", name, int64(v)))
			}
		}
		sort.Strings(out)
		return out
	}
	st["rcode-counts"] = prefixed("num.answer.rcode.")
	st["query-type-counts"] = prefixed("num.query.type.")
	st["blocked"] = prefixed("num.rpz.action.")
	if text, err := s.control(ctx, nil, "dump_infra"); err == nil {
		st["upstreams"] = ParseInfra(text)
	}
	if text, err := s.control(ctx, nil, "list_insecure"); err == nil {
		r := Render(c, s.o.Paths, now, Inputs{Dyn: s.dynamic()})
		var out []string
		for _, l := range strings.Fields(text) {
			line := l
			for _, in := range r.Insecure {
				if fqdn(in.Domain) == l && !in.Until.IsZero() {
					line += " until " + in.Until.Format(time.RFC3339)
				}
			}
			out = append(out, line)
		}
		st["insecure-domains"] = out
	}
	return st, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{dnss.Path, dnss.StaticPath, dnss.ForwardPath, dnss.AccessPath, dnss.BlocklistPath, dnss.ViewPath}
}

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	cfg := schema.EmptyConfig()
	var runEff *schema.Effective
	if env := recon.ActionEnvFrom(ctx); env != nil && env.Running != nil {
		runEff = env.Running()
		cfg = runEff.Config
	}
	arg := func(k string) string { v, _ := args[k].(string); return v }
	run := func(a ...string) (map[string]any, error) {
		out, err := s.control(ctx, nil, a...)
		if err != nil {
			return nil, fmt.Errorf("%s: %v: %s", a[0], err, strings.TrimSpace(out))
		}
		return map[string]any{"result": strings.TrimSpace(out)}, nil
	}
	switch path + " " + name {
	case dnss.ViewPath + " flush-cache", dnss.ForwardPath + " flush", dnss.ForwardPath + " test":
		if row == nil {
			return nil, recon.BadArg("selector", "E-DNS-30", "%s needs a row", name)
		}
	}
	switch path + " " + name {
	case dnss.ViewPath + " flush-cache":
		out, err := s.viewControl(ctx, s.viewPaths(row.Get("name").Str()), "flush_zone", ".")
		if err != nil {
			return nil, fmt.Errorf("flush_zone: %v: %s", err, strings.TrimSpace(out))
		}
		return map[string]any{"result": strings.TrimSpace(out)}, nil
	case dnss.Path + " flush-cache":
		return run("flush_zone", ".")
	case dnss.Path + " flush-name":
		if strings.TrimSuffix(arg("name"), ".") == "" {
			return nil, recon.BadArg("name", "E-DNS-33", "flush-name needs a name")
		}
		return run("flush", fqdn(strings.TrimSuffix(arg("name"), ".")))
	case dnss.Path + " flush-zone":
		if strings.TrimSuffix(arg("zone"), ".") == "" {
			return nil, recon.BadArg("zone", "E-DNS-33", "flush-zone needs a zone")
		}
		return run("flush_zone", fqdn(strings.TrimSuffix(arg("zone"), ".")))
	case dnss.Path + " flush-bogus":
		return run("flush_bogus")
	case dnss.Path + " flush-negative":
		return run("flush_negative")
	case dnss.ForwardPath + " flush":
		z, _ := dnss.EffectiveZone(row.Get("zone").Str())
		return run("flush_zone", fqdn(z))
	case dnss.ForwardPath + " test":
		z, _ := dnss.EffectiveZone(row.Get("zone").Str())
		var results []string
		for _, it := range row.Get("servers").Items() {
			results = append(results, testServer(ctx, it.Str(), fqdn(z), row.Get("use-tls").Bool()))
		}
		return map[string]any{"results": results}, nil
	case dnss.StaticPath + " export":
		return map[string]any{"file": recon.BytesFile("dns-static.csv", "text/csv", []byte(exportCSV(cfg)), nil)}, nil
	case dnss.StaticPath + " import":
		return s.importCSV(ctx, arg("csv"), arg("candidate"))
	case dnss.BlocklistPath + " fetch-now":
		if row == nil {
			return nil, recon.BadArg("selector", "E-DNS-30", "fetch-now needs a feed")
		}
		if err := s.fetchNow(row.ID, row.Get("name").Str()); err != nil {
			return nil, err
		}
		return map[string]any{"result": "fetching " + row.Get("name").Str() + " now"}, nil
	case dnss.AccessPath + " check":
		a, err := netip.ParseAddr(arg("address"))
		if err != nil {
			return nil, recon.BadArg("address", "E-DNS-31", "address must be an IP address")
		}
		zp := func(z string) []string { return dnss.ZonePrefixes(cfg, z) }
		if runEff != nil {
			zp = func(z string) []string { return dnss.ZonePrefixesEff(runEff, z) }
		}
		return checkAccess(cfg, zp, a), nil
	}
	return nil, fmt.Errorf("no action %s on %s", name, path)
}

// testServer asks one server for a zone's SOA, with Go's resolver dialled to it, over TLS if asked.
func testServer(ctx context.Context, server, zone string, useTLS bool) string {
	sv, err := dnss.ParseServer(server)
	if err != nil {
		return server + ": " + err.Error()
	}
	port := sv.Port
	if port == 0 {
		port = map[bool]int{false: 53, true: 853}[useTLS]
	}
	addr := netip.AddrPortFrom(sv.Addr, uint16(port)).String()
	r := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		d := net.Dialer{Timeout: 3 * time.Second}
		if useTLS {
			return tls.DialWithDialer(&d, "tcp", addr, &tls.Config{ServerName: sv.TLSName})
		}
		return d.DialContext(ctx, network, addr)
	}}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	start := time.Now()
	ns, err := r.LookupNS(ctx, zone)
	took := time.Since(start).Round(time.Millisecond)
	if err != nil {
		return fmt.Sprintf("%s: no answer for %s after %s: %v", server, zone, took, err)
	}
	var names []string
	for _, n := range ns {
		names = append(names, n.Host)
	}
	return fmt.Sprintf("%s: answered for %s in %s, NS %s", server, zone, took, strings.Join(names, " "))
}

// exportCSV writes every static record with the fields any of them set.
func exportCSV(c *schema.Config) string {
	var cols []string
	for _, f := range dnss.Static.Fields {
		for _, r := range c.Rows(dnss.StaticPath) {
			if !r.Get(f.Name).IsZero() {
				cols = append(cols, f.Name)
				break
			}
		}
	}
	var b strings.Builder
	w := csv.NewWriter(&b)
	w.Write(cols)
	for _, r := range c.Rows(dnss.StaticPath) {
		row := make([]string, len(cols))
		for i, col := range cols {
			v := r.Get(col)
			if items := v.Items(); len(items) > 0 && strings.HasPrefix(v.String(), "[") {
				row[i] = v.String()
			} else {
				row[i] = v.Str()
			}
		}
		w.Write(row)
	}
	w.Flush()
	return b.String()
}

// importCSV stages each row into a candidate, through the same checks as any other edit.
func (s *Subsystem) importCSV(ctx context.Context, text, candidate string) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.Stage == nil {
		return nil, recon.BadArg("candidate", "E-DNS-IMPORT", "import needs a candidate to stage into")
	}
	rows, err := csv.NewReader(strings.NewReader(text)).ReadAll()
	if err != nil {
		return nil, recon.BadArg("csv", "E-DNS-IMPORT", "%v", err)
	}
	if len(rows) < 1 {
		return nil, recon.BadArg("csv", "E-DNS-IMPORT", "the CSV has no header")
	}
	head := rows[0]
	for _, h := range head {
		if dnss.Static.Field(h) == nil {
			return nil, recon.BadArg("csv", "E-DNS-IMPORT", "no field %q in /ip/dns/static", h)
		}
	}
	n := 0
	for i, rec := range rows[1:] {
		fields := map[string]any{}
		for j, v := range rec {
			if j < len(head) && v != "" {
				fields[head[j]] = v
			}
		}
		if err := env.Stage(candidate, dnss.StaticPath, fields); err != nil {
			return map[string]any{"staged": n}, fmt.Errorf("row %d: %w", i+2, err)
		}
		n++
	}
	return map[string]any{"staged": n}, nil
}

// checkAccess is which entry an address meets, the most specific, and what the firewall does.
func checkAccess(c *schema.Config, zp func(string) []string, a netip.Addr) map[string]any {
	best, bestBits, action := "", -1, "refuse"
	if a.IsLoopback() {
		return map[string]any{"entry": "the box's own loopback", "action": "allow", "firewall": "not involved"}
	}
	for _, r := range enabled(c.Rows(dnss.AccessPath)) {
		for _, p := range dnss.ExpandAccessWith(zp, c, r) {
			pf, err := netip.ParsePrefix(p)
			if err == nil && pf.Contains(a) && pf.Bits() > bestBits {
				best, bestBits, action = r.ID+" ("+p+")", pf.Bits(), r.Get("action").Str()
			}
		}
	}
	if best == "" {
		best = "none, so unbound refuses it"
	}
	return map[string]any{"entry": best, "action": action, "firewall": "see the entry's firewall-state, and /firewall/simulate for this address to the box on port 53"}
}

// Alerts implements recon.Alerter: unbound not running when it should be, as every client's queries
// then fail.
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	d, ok := desired.(Desired)
	if !ok || !d.Enabled {
		return s.blocklistAlerts()
	}
	if _, err := s.control(ctx, nil, "status"); err != nil {
		return append(s.blocklistAlerts(), recon.Alert{Kind: "dns-down", Detail: "unbound isn't answering its control socket, so the resolver is down"})
	}
	return append(append(s.blocklistAlerts(), s.leaseAlerts()...), s.listenMissAlert(d.Listen)...)
}

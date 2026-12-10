package bird

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/user"
	"regexp"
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

// chownBird gives the config to BIRD's group, which reads it again on configure after dropping
// root. Where the user doesn't exist, as in tests, it's left alone.
func chownBird(path, name string) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return
	}
	gid, _ := strconv.Atoi(g.Gid)
	os.Chown(path, 0, gid)
}

// prepareRunDir makes the run directory and gives it to BIRD's user and group, who create the pid
// file in it. Where the user doesn't exist, as in unit tests, it's only made. The directory is BIRD's
// alone, in one only root can change: given the core's own, BIRD's user could replace the core's
// sockets and other daemons' directories (A-1961). It is given by its descriptor, never through a link.
func prepareRunDir(dir, name string) error {
	uid, gid := -1, -1
	if u, err := user.Lookup(name); err == nil {
		uid, _ = strconv.Atoi(u.Uid)
		gid, _ = strconv.Atoi(u.Gid)
	}
	if err := safefs.MkdirOwned(dir, 0o755, uid, gid); err != nil {
		return fmt.Errorf("BIRD's run directory %s, for %s: %w", dir, name, err)
	}
	return nil
}

// runDirFacts is what a failed start needs looked at: the run directory, the user, the command.
func runDirFacts(dir, name string, cmd []string) string {
	facts := "command: " + strings.Join(cmd, " ")
	if fi, err := os.Stat(dir); err != nil {
		facts += "\nrun directory: " + err.Error()
	} else {
		facts += fmt.Sprintf("\nrun directory %s: %s", dir, fi.Mode())
		if st, ok := statOwner(fi); ok {
			facts += ", owner " + st
		}
	}
	if u, err := user.Lookup(name); err != nil {
		facts += "\nuser " + name + ": " + err.Error()
	} else {
		facts += fmt.Sprintf("\nuser %s: uid %s gid %s", name, u.Uid, u.Gid)
	}
	return facts
}

// StartProbe writes a config and starts BIRD from it exactly as the subsystem does, asks it for
// show status, and stops it: start-up problems show in the lab's parse round too. dir and runDir
// are where the subsystem's Dir and RunDir would be.
func StartProbe(ctx context.Context, birdPath, dir, runDir, text string) (string, error) {
	s := New(Options{Dir: dir, RunDir: runDir, Bird: birdPath})
	m := Model{Needed: true, Global: text}
	d := State{Model: m}
	if err := s.Apply(ctx, []recon.Op{{Kind: "start", Object: "bird", Data: d}}); err != nil {
		return "", err
	}
	defer s.o.Proc.Stop()
	var last error
	for i := 0; i < 40; i++ {
		rep, err := s.o.Ctl.Do(ctx, "show status")
		if err == nil {
			return strings.Join(rep.Lines(), "\n"), nil
		}
		last = err
		time.Sleep(100 * time.Millisecond)
	}
	return "", fmt.Errorf("BIRD started and didn't answer show status: %v\n%s", last, runDirFacts(runDir, s.o.User, nil))
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{routing.BirdPath, routing.BGPPeerPath, routing.BGPInstancePath, routing.OSPFInstancePath, routing.RPKIPath, routing.FilterPath, routing.PrefixListPath}
}

func (s *Subsystem) applied() Model {
	st, _ := s.Actual(context.Background())
	if a, ok := st.(State); ok {
		return a.Model
	}
	return Model{}
}

// listing is what the rows of one status listing share: the applied model, BIRD's protocol
// dump and its route counts, each read the first time a row asks and never again for that
// listing. A row asked alone gets a listing of its own, so it reads what it always read.
type listing struct {
	s       *Subsystem
	model   *Model
	ps      map[string]ctl.Protocol
	psErr   error
	psRead  bool
	counts  map[string]any
	countOK map[string]bool
}

func (l *listing) applied() Model {
	if l.model == nil {
		m := l.s.applied()
		l.model = &m
	}
	return *l.model
}

func (l *listing) protocols(ctx context.Context) (map[string]ctl.Protocol, error) {
	if !l.psRead {
		l.ps, l.psErr = l.s.protocols(ctx)
		l.psRead = true
	}
	return l.ps, l.psErr
}

// routeCount is the number of routes in a BIRD table, read once for the listing.
func (l *listing) routeCount(ctx context.Context, table string) (any, bool) {
	if l.counts == nil {
		l.counts, l.countOK = map[string]any{}, map[string]bool{}
	}
	if _, done := l.countOK[table]; !done {
		l.countOK[table] = false
		if rep, err := l.s.o.Ctl.Do(ctx, "show route table "+table+" count"); err == nil {
			if n, ok := ctl.RouteCount(rep); ok {
				l.counts[table], l.countOK[table] = n, true
			}
		}
	}
	return l.counts[table], l.countOK[table]
}

func (s *Subsystem) protocols(ctx context.Context) (map[string]ctl.Protocol, error) {
	rep, err := s.o.Ctl.Do(ctx, "show protocols all")
	if err != nil {
		return nil, err
	}
	out := map[string]ctl.Protocol{}
	for _, p := range ctl.ParseProtocols(rep) {
		out[p.Name] = p
	}
	return out, nil
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	return s.rowStatus(ctx, row, &listing{s: s})
}

// StatusRows implements recon.ListStatusSource: the applied model and BIRD's protocols are read
// once for every row of the listing, not once for each.
func (s *Subsystem) StatusRows(ctx context.Context, path string, rows []schema.EffRow) []recon.RowStatus {
	l := &listing{s: s}
	out := make([]recon.RowStatus, len(rows))
	for i, r := range rows {
		out[i].Status, out[i].Err = s.rowStatus(ctx, r, l)
	}
	return out
}

func (s *Subsystem) rowStatus(ctx context.Context, row schema.EffRow, l *listing) (map[string]any, error) {
	e := row.Effective()
	m := l.applied()
	switch row.Path() {
	case routing.BirdPath:
		return s.birdStatus(ctx, e, m), nil
	case routing.PrefixListPath:
		s.mu.Lock()
		li := s.lists[row.ID]
		s.mu.Unlock()
		return map[string]any{"count-ipv4": li.V4, "count-ipv6": li.V6, "entries-left-out": li.Skipped, "bird-name": conf.Name("pl", row.ID)}, nil
	case routing.BGPPeerPath:
		name := conf.Name("bgp", row.ID)
		cfg, _ := e.Config.Row(routing.BGPPeerPath, row.ID)
		var limits, inherited []string
		for _, fam := range []int{4, 6} {
			n, src := conf.ReceiveLimit(e, cfg, fam)
			limits = append(limits, fmt.Sprintf("ipv%d %d (%s)", fam, n, src))
		}
		if t := cfg.Get("template").Str(); t != "" {
			if tr, ok := e.Config.Row(routing.BGPTemplatePath, t); ok {
				for _, f := range tr.Names() {
					if f == "name" || f == "instance" || !cfg.Get(f).IsZero() {
						continue
					}
					inherited = append(inherited, f+"="+tr.Get(f).String()+" from template "+tr.Get("name").Str())
				}
			}
		}
		out := map[string]any{"session": row.Get("name").Str(), "bird-name": name, "effective-receive-limit": limits,
			"inherited": nonNil(inherited), "compiled-filter-names": []string{name + "_in4", name + "_out4", name + "_in6", name + "_out6"},
			"resolved-interface": "waiting", "resolved-remote-address": ctl.Unknown}
		if ps, err := l.protocols(ctx); err == nil {
			if p, ok := ps[name]; ok && p.Detail != nil {
				out["resolved-remote-address"] = p.Detail.Get("Neighbor address")
				if _, dev, ok := strings.Cut(p.Detail.Get("Neighbor address"), "%"); ok {
					out["resolved-interface"] = dev
				}
			}
		}
		if si := cfg.Get("source-interface").Str(); si != "" {
			out["resolved-interface"] = si
		}
		return out, nil
	case routing.BGPInstancePath:
		out := map[string]any{"router-id-actual": ctl.Unknown, "peer-count": 0, "routes-ipv4": ctl.Unknown, "routes-ipv6": ctl.Unknown}
		ps, perr := l.protocols(ctx)
		peers, est := 0, 0
		for _, p := range e.Rows(routing.BGPPeerPath) {
			cfg, _ := e.Config.Row(routing.BGPPeerPath, p.ID)
			if in, ok := routing.PeerInstance(e.Config, cfg); ok && in.ID == row.ID {
				peers++
				if bp, ok := ps[conf.Name("bgp", p.ID)]; ok && strings.HasPrefix(bp.Info, "Established") {
					est++
					out["router-id-actual"] = routerIDOf(bp)
				}
			}
		}
		out["peer-count"] = peers
		// Left out when the daemon did not answer: 0 beside the true peer-count says no session is up.
		if perr == nil {
			out["established-count"] = est
		}
		for _, fam := range []int{4, 6} {
			t := "master" + strconv.Itoa(fam)
			if n, ok := l.routeCount(ctx, t); ok {
				out[fmt.Sprintf("routes-ipv%d", fam)] = n
			}
		}
		return out, nil
	case routing.OSPFInstancePath:
		out := map[string]any{"state": "not-running", "since": ctl.Unknown, "last-error": "", "router-id-actual": ctl.Unknown}
		if ps, err := l.protocols(ctx); err == nil {
			if p, ok := ps[conf.Name("ospf", row.ID)]; ok {
				out["state"], out["since"] = p.State, p.Since
				if p.Info != "" {
					out["state-info"] = p.Info
				}
				if p.Detail != nil {
					if le := p.Detail.Get("Last error"); le != ctl.Unknown {
						out["last-error"] = le
					}
					out["router-id-actual"] = routerIDOf(p)
				}
				for _, c := range p.Channels() {
					out["routes-imported"], out["routes-exported"] = c.Imported, c.Exported
				}
			}
		}
		return out, nil
	case routing.RPKIPath:
		out := map[string]any{"state": "not-running", "last-error": ""}
		if ps, err := l.protocols(ctx); err == nil {
			if p, ok := ps[conf.Name("rpki", row.ID)]; ok {
				out["state"] = p.State
				if p.Info != "" {
					out["state-info"] = p.Info
				}
				if p.Detail != nil {
					out["cache-state"] = p.Detail.Get("Cache server")
					out["last-update"] = p.Detail.Get("Last update")
				}
			}
		}
		return out, nil
	case routing.FilterPath:
		chain := row.Get("chain").Str()
		return map[string]any{"bird-filter-name": conf.ChainFunction(chain, 4) + ", " + conf.ChainFunction(chain, 6),
			"contains-raw": chainHasRaw(e, chain)}, nil
	}
	return map[string]any{}, nil
}

func routerIDOf(p ctl.Protocol) string {
	if p.Detail == nil {
		return ctl.Unknown
	}
	if v := p.Detail.Get("Router ID"); v != ctl.Unknown {
		return v
	}
	return ctl.Unknown
}

func chainHasRaw(e *schema.Effective, chain string) bool {
	for _, r := range e.Rows(routing.FilterPath) {
		if r.Get("chain").Str() == chain && r.Get("action").Str() == "raw" {
			return true
		}
	}
	return false
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Subsystem) birdStatus(ctx context.Context, e *schema.Effective, m Model) map[string]any {
	out := map[string]any{"state": "not needed", "version": ctl.Unknown, "last-reconfiguration": ctl.Unknown,
		"router-id-actual": ctl.Unknown, "router-id-source": "configured", "config-check": ""}
	s.mu.Lock()
	out["restarts"] = s.restarts
	s.mu.Unlock()
	switch v := e.Rows(routing.BirdPath)[0].Get("router-id").Str(); {
	case v != "" && v != "auto":
	default:
		if _, ok := conf.LoopbackRouterID(e.Config); ok {
			out["router-id-source"] = "loopback"
		} else {
			out["router-id-source"] = "generated"
		}
	}
	if !m.Needed {
		return out
	}
	if s.o.Proc.PID() == 0 {
		out["state"] = "stopped"
		return out
	}
	out["state"] = "running"
	if rep, err := s.o.Ctl.Do(ctx, "show status"); err == nil {
		st := ctl.ParseStatus(rep)
		out["version"], out["router-id-actual"], out["last-reconfiguration"] = st.Version, st.RouterID, st.LastReconfig
		if t, ok := ctl.ParseTime(st.LastReboot); ok {
			out["uptime"] = max(0, int64(s.o.Now().Sub(t)/time.Second))
		}
	} else {
		out["state"] = "not answering: " + err.Error()
	}
	if rep, err := s.o.Ctl.Do(ctx, "show memory"); err == nil {
		if mem := ctl.ParseMemory(rep); mem.OK {
			out["memory-tables"], out["memory-attributes"], out["memory-protocols"], out["memory-total"] = mem.Tables, mem.Attributes, mem.Protocols, mem.Total
		}
	}
	return out
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string {
	return []string{routing.BGPSessionPath, routing.BGPHistoryPath, routing.OSPFNeighborPath, routing.BFDSessionPath}
}

// View implements recon.ViewSource.
func (s *Subsystem) View(ctx context.Context, path string, query map[string]string) ([]map[string]any, error) {
	m := s.applied()
	out := []map[string]any{}
	switch path {
	case routing.BGPHistoryPath:
		for _, p := range s.hist.load() {
			row := map[string]any{"peer": label(m, p.Protocol), "start": p.Start, "end": "", "end-reason": p.EndReason, "duration": "", "down-before": ""}
			if !p.End.IsZero() {
				row["end"], row["duration"] = p.End, p.End.Sub(p.Start).String()
			}
			if !p.DownSince.IsZero() {
				row["down-before"] = p.Start.Sub(p.DownSince).String()
			}
			if code, sub, msg, ok := notification(p.EndReason); ok {
				row["notification-code"], row["notification-subcode"], row["shutdown-message"] = code, sub, msg
			}
			out = append(out, row)
		}
		return out, nil
	}
	if !m.Needed || s.o.Proc.PID() == 0 {
		return out, nil
	}
	switch path {
	case routing.BGPSessionPath:
		ps, err := s.protocols(ctx)
		if err != nil {
			return nil, err
		}
		// The BFD session serving each peer, by its address and interface. A failed read leaves
		// bfd-state unknown rather than saying there's none.
		var bfd []ctl.BFDSession
		bfdRead := false
		if rep, err := s.o.Ctl.Do(ctx, "show bfd sessions all"); err == nil {
			bfd, bfdRead = ctl.ParseBFDSessions(rep), true
		}
		for name, p := range ps {
			o, ok := m.Names[name]
			if !ok || p.Proto != "BGP" {
				continue
			}
			row := sessionRow(o, p, s.o.Now())
			row["bfd-state"] = ctl.Unknown
			if bfdRead {
				row["bfd-state"] = bfdStateFor(fmt.Sprint(row["neighbor-address"]), bfd)
			}
			out = append(out, row)
		}
	case routing.OSPFNeighborPath:
		rep, err := s.o.Ctl.Do(ctx, "show ospf neighbors")
		if err != nil {
			return nil, err
		}
		for _, n := range ctl.ParseOSPFNeighbors(rep) {
			out = append(out, map[string]any{"instance": label(m, n.Protocol), "router-id": n.RouterID, "priority": n.Priority, "state": n.State,
				"position": n.Position, "timeout": n.DeadTime, "interface": n.Interface, "address": n.Address})
		}
	case routing.BFDSessionPath:
		rep, err := s.o.Ctl.Do(ctx, "show bfd sessions all")
		if err != nil {
			return nil, err
		}
		for _, b := range ctl.ParseBFDSessions(rep) {
			d := b.Detail
			out = append(out, map[string]any{"address": d.Get("Address"), "interface": d.Get("Interface"), "session-type": d.Get("Session type"),
				"state": d.Get("Session state"), "multihop": d.Get("Session type") == "Multihop", "remote-state": d.Get("Remote state"),
				"last-change": d.Get("Last state change"), "local-diagnostic": d.Get("Local diagnostic"), "remote-diagnostic": d.Get("Remote diagnostic"),
				"local-discriminator": d.Get("Local discriminator"), "remote-discriminator": d.Get("Remote discriminator"),
				"transmit-timer": d.Get("Transmit timer"), "detect-timer": d.Get("Detect timer")})
		}
	}
	return out, nil
}

// bfdStateFor finds the BFD session for a BGP neighbor, written address or address%interface as
// BIRD prints it, and gives its state, or "none" when no session serves it.
func bfdStateFor(neighbor string, sessions []ctl.BFDSession) string {
	addr, iface, _ := strings.Cut(neighbor, "%")
	want, err := netip.ParseAddr(addr)
	if err != nil {
		return "none"
	}
	for _, b := range sessions {
		got, err := netip.ParseAddr(b.Detail.Get("Address"))
		if err != nil || got != want {
			continue
		}
		if iface != "" && want.IsLinkLocalUnicast() && b.Detail.Get("Interface") != iface {
			continue
		}
		return b.Detail.Get("Session state")
	}
	return "none"
}

func sessionRow(o conf.Origin, p ctl.Protocol, now time.Time) map[string]any {
	d := p.Detail
	if d == nil {
		d = &ctl.Node{}
	}
	hr, hl := ctl.Timer(d.Get("Hold timer"))
	kr, kl := ctl.Timer(d.Get("Keepalive timer"))
	row := map[string]any{"name": o.Name, "state": d.Get("BGP state"), "protocol-state": p.State + " " + p.Info,
		"neighbor-address": d.Get("Neighbor address"), "neighbor-as": d.Get("Neighbor AS"), "local-as": d.Get("Local AS"),
		"neighbor-id": d.Get("Neighbor ID"), "source-address": d.Get("Source address"), "session-flags": strings.Fields(d.Get("Session")),
		"hold-time": hl, "hold-timer-remaining": hr, "keepalive-time": kl, "keepalive-timer-remaining": kr,
		"send-hold-timer": d.Get("Send hold timer"), "tx-pending": d.Get("TX pending"), "error-wait-timer": d.Get("Error wait"),
		"connect-delay-timer": d.Get("Connect delay"), "restart-timer": d.Get("Restart timer"), "last-error": "", "last-error-class": ""}
	if strings.HasPrefix(p.Info, "Established") {
		if t, ok := ctl.ParseTime(p.Since); ok {
			row["uptime"] = max(0, int64(now.Sub(t)/time.Second))
		}
	}
	if le := d.Get("Last error"); le != ctl.Unknown {
		row["last-error"], row["last-error-class"] = le, ctl.ErrorClass(le)
		switch ctl.ErrorClass(le) {
		case "Received:":
			row["last-notification-received"] = le
		case "BGP Error:":
			row["last-notification-sent"] = le
		}
	}
	for _, k := range [][2]string{{"Local capabilities", "local-capabilities"}, {"Neighbor capabilities", "neighbor-capabilities"}} {
		var caps []string
		if n := d.Find(k[0]); n != nil {
			for _, c := range n.Children {
				caps = append(caps, c.Key)
			}
		}
		row[k[1]] = nonNil(caps)
	}
	var chState, imp, filt, exp, pref, table []string
	limitHitNow := false
	for _, c := range p.Channels() {
		chState = append(chState, c.Name+" "+c.State)
		imp = append(imp, c.Name+" "+c.Imported)
		filt = append(filt, c.Name+" "+c.Filtered)
		exp = append(exp, c.Name+" "+c.Exported)
		pref = append(pref, c.Name+" "+c.Preferred)
		table = append(table, c.Name+" "+c.Table)
	}
	if strings.Contains(p.Info, "limit") {
		limitHitNow = true
	}
	row["channel-state"], row["prefixes-accepted"], row["prefixes-filtered"], row["prefixes-advertised"], row["prefixes-preferred"], row["channel-table"] =
		nonNil(chState), nonNil(imp), nonNil(filt), nonNil(exp), nonNil(pref), nonNil(table)
	row["limit-hit"] = limitHitNow
	return row
}

var reNotif = regexp.MustCompile(`Received: (.+?)(?:: "?(.*?)"?)?$`)

// notification reads a decoded end reason. BIRD writes the names itself, so they're kept as they
// are, and a shutdown message after the last colon is split off.
func notification(reason string) (string, string, string, bool) {
	if !strings.HasPrefix(reason, "Received: ") && !strings.HasPrefix(reason, "BGP Error: ") {
		return "", "", "", false
	}
	body := reason[strings.Index(reason, ": ")+2:]
	code, rest, _ := strings.Cut(body, ": ")
	sub, msg, _ := strings.Cut(rest, ": ")
	_ = reNotif
	return code, sub, strings.Trim(msg, `"`), true
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{routing.BirdPath, routing.BGPSessionPath, routing.BGPPeerPath, routing.BGPInstancePath, routing.OSPFInstancePath, routing.OSPFAreaPath, routing.OSPFInterfacePath, routing.OSPFNeighborPath, routing.BFDSessionPath, routing.FilterPath, routing.RPKIPath, routing.Table.Path}
}

// birdMessage writes a shutdown message as BIRD's command reads it: between plain quotes, with no
// escapes, as BIRD's strings have none. Go's %q would write a backslash twice and a quote as \", which
// ends BIRD's string and fails the command. What a plain string can't carry is refused.
func birdMessage(msg string) (string, error) {
	if bad := conf.UnwritableInString(msg); bad != "" {
		return "", recon.BadArg("message", "E-BIRD-3", "the message holds %s, which BIRD's command can't carry: leave it out", bad)
	}
	return `"` + msg + `"`, nil
}

var errNotRunning = recon.Unavailable("E-BIRD-1", "BIRD isn't running: nothing configured needs it")

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	m := s.applied()
	str := func(k string) string { v, _ := args[k].(string); return v }
	switch {
	case name == "show-config":
		text := m.Global + m.Filters + m.Protocols
		if row != nil {
			text = m.Sessions[birdName(path, row.ID)]
		}
		if row != nil && path == routing.BGPInstancePath {
			// An instance is an AS and a router id the peers use: its text is what its peers' protocols say.
			var err error
			if text, err = s.instanceConfig(m, row.ID); err != nil {
				return nil, err
			}
		}
		return map[string]any{"config": maskSecrets(text)}, nil
	case path == routing.FilterPath && name == "show-compiled":
		return map[string]any{"config": m.Filters}, nil
	case path == routing.FilterPath && name == "test":
		return s.filterTest(ctx, args)
	case path == routing.Table.Path && name != "mrt-dump":
		return nil, recon.ErrNoAction
	case path == routing.BirdPath && name == "configure-check":
		if !m.Needed {
			return map[string]any{"result": "nothing to check: BIRD isn't needed"}, nil
		}
		if err := s.Check(ctx, s.Plan(State{Model: m}, nil)); err != nil {
			return map[string]any{"result": err.Error()}, nil
		}
		return map[string]any{"result": "ok"}, nil
	}
	if !m.Needed || s.o.Proc.PID() == 0 {
		return nil, errNotRunning
	}
	if path == routing.Table.Path {
		return s.mrtDump(ctx, m, row, str("table"))
	}
	switch path {
	case routing.OSPFAreaPath, routing.OSPFInterfacePath, routing.OSPFNeighborPath, routing.BFDSessionPath:
		return s.showOSPFBFD(ctx, m, path, name, row, selector, args)
	}
	proto := ""
	if row != nil {
		proto = birdName(path, row.ID)
	}
	if path == routing.BGPSessionPath {
		// A session is named by its peer.
		for n, o := range m.Names {
			if o.Path == routing.BGPPeerPath && (o.Name == selector || o.ID == selector) {
				proto = n
			}
		}
		if proto == "" && name != "lookup" {
			return nil, recon.BadArg("selector", "E-BIRD-2", "no BGP session for %q", selector)
		}
	}
	var cmd string
	switch name {
	case "enable", "clear-limit":
		cmd = fmt.Sprintf("enable %q", proto)
	case "disable", "stop":
		cmd = fmt.Sprintf("disable %q", proto)
		if msg := str("message"); msg != "" {
			q, err := birdMessage(msg)
			if err != nil {
				return nil, err
			}
			cmd = fmt.Sprintf("disable %q %s", proto, q)
		}
	case "reset", "restart":
		if path == routing.BirdPath {
			return nil, recon.Refused("E-BIRD-4", "a restart of BIRD is a commit's restart: change a daemon-wide setting, or use graceful-restart")
		}
		cmd = fmt.Sprintf("restart %q", proto)
		if msg := str("message"); msg != "" {
			q, err := birdMessage(msg)
			if err != nil {
				return nil, err
			}
			cmd = fmt.Sprintf("restart %q %s", proto, q)
		}
	case "refresh-in":
		cmd = fmt.Sprintf("reload bgp in %q", proto)
	case "resend-out":
		cmd = fmt.Sprintf("reload bgp out %q", proto)
	case "reload-filters":
		dir := str("direction")
		switch dir {
		case "in", "out":
			cmd = fmt.Sprintf("reload filters %s %q", dir, proto)
		default:
			cmd = fmt.Sprintf("reload filters %q", proto)
		}
		if proto == "" {
			cmd = "reload filters all"
		}
	case "graceful-restart":
		cmd = "graceful restart"
	case "show-routes":
		return s.showRoutes(ctx, m, proto, args)
	case "lookup":
		addr := strings.TrimSpace(str("address"))
		if _, err := parseAddrOrPrefix(addr); err != nil {
			return nil, recon.BadArg("address", "E-BIRD-3", "address must be an address or a prefix, such as 192.0.2.1 or 2001:db8::/32")
		}
		cmd = fmt.Sprintf("show route for %s all", addr)
	case "show-lsdb":
		var err error
		self, _ := args["self"].(bool)
		if cmd, err = lsadbCommand(proto, str("area"), str("type"), str("router"), self); err != nil {
			return nil, err
		}
	case "show-state", "show-topology":
		// The OSPF show commands take the protocol as a symbol, not a quoted name (a quoted one is a syntax error).
		sym, err := bareName(proto)
		if err != nil {
			return nil, err
		}
		cmd = "show ospf " + strings.TrimPrefix(name, "show-") + " " + sym
	default:
		return nil, fmt.Errorf("%s on %s isn't built yet", name, path)
	}
	rep, err := s.o.Ctl.Do(ctx, cmd)
	if err != nil {
		return nil, err
	}
	out := map[string]any{"command": cmd, "reply": rep.Lines()}
	if name == "show-routes" || name == "lookup" {
		var routes []map[string]any
		for _, r := range ctl.ParseRoutes(rep) {
			routes = append(routes, map[string]any{"prefix": r.Prefix, "protocol": label(m, r.Protocol), "best": r.Best, "attributes": r.Attrs, "raw": r.Raw})
		}
		out["routes"] = routes
	}
	return out, nil
}

// parseAddrOrPrefix reads an address or a prefix, with no zone.
func parseAddrOrPrefix(v string) (netip.Prefix, error) {
	if a, err := netip.ParseAddr(v); err == nil && a.Zone() == "" {
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, err
	}
	return p, nil
}

// routesCommands is the inspector's commands for a view, as the catalogue's table has it. The two
// views that read a channel's table name the channel, and a peer's channels are one for each family
// it carries, so with no family given both are asked for and the one the peer doesn't carry is
// answered with an error that is ignored when the other answers.
func routesCommands(proto, view, prefix, family string) []string {
	p := ""
	if prefix != "" {
		p = " " + prefix
	}
	fams := []string{"ipv4", "ipv6"}
	if family != "" {
		fams = []string{family}
	}
	var out []string
	switch view {
	case "received":
		for _, f := range fams {
			out = append(out, fmt.Sprintf("show route%s import table %s.%s all", p, proto, f))
		}
	case "sent":
		for _, f := range fams {
			out = append(out, fmt.Sprintf("show route%s export table %s.%s all", p, proto, f))
		}
	case "filtered":
		out = []string{fmt.Sprintf("show route%s filtered protocol %s all", p, proto)}
	case "candidates-out":
		out = []string{fmt.Sprintf("show route%s preexport %s all", p, proto)}
	case "advertised":
		out = []string{fmt.Sprintf("show route%s export %s all", p, proto)}
	case "rejected-out":
		out = []string{fmt.Sprintf("show route%s noexport %s all", p, proto)}
	default:
		out = []string{fmt.Sprintf("show route%s protocol %s all", p, proto)}
	}
	return out
}

var errEnough = errors.New("enough routes")

// showRoutes is the route inspector: the view's routes of one family or both, from after the prefix
// named, at most limit of them. A reply is read as it arrives and the read stops at the limit, so a
// peer with a full table can be paged through, where the reply as a whole is more than may be held.
func (s *Subsystem) showRoutes(ctx context.Context, m Model, proto string, args map[string]any) (map[string]any, error) {
	str := func(k string) string { v, _ := args[k].(string); return v }
	limit := 1000
	switch v := args["limit"].(type) {
	case int:
		limit = v
	case int64:
		limit = int(v)
	case float64:
		limit = int(v)
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			limit = n
		}
	}
	if limit < 1 || limit > 100000 {
		return nil, recon.BadArg("limit", "E-BIRD-3", "limit must be between 1 and 100000")
	}
	family, after := str("family"), str("after")
	if family != "" && family != "ipv4" && family != "ipv6" {
		return nil, recon.BadArg("family", "E-BIRD-3", "family must be ipv4 or ipv6")
	}
	if pre := str("prefix"); pre != "" {
		if _, err := parseAddrOrPrefix(pre); err != nil {
			return nil, recon.BadArg("prefix", "E-BIRD-3", "prefix must be an address or a prefix")
		}
	}
	cmds := routesCommands(proto, str("view"), str("prefix"), family)
	routes := []map[string]any{}
	var raw []string
	var firstErr error
	answered, seenAfter, inAfter, truncated := 0, after == "", false, false
	last := ""
	var cut error // a read that ended for a reason that is not BIRD's own answer, which leaves the list short
	for _, cmd := range cmds {
		err := streamRoutes(ctx, s.o.Ctl, cmd, func(r ctl.Route) error {
			if !seenAfter {
				// Every route of the prefix named is skipped, not only the first.
				if r.Prefix == after {
					inAfter = true
				} else if inAfter {
					seenAfter = true
				}
				if !seenAfter {
					return nil
				}
			}
			if family == "ipv4" && strings.Contains(r.Prefix, ":") || family == "ipv6" && !strings.Contains(r.Prefix, ":") {
				return nil
			}
			// The limit is met only between prefixes, so a continuation after the last prefix shown
			// never skips a second route of it.
			if len(routes) >= limit && r.Prefix != last {
				truncated = true
				return errEnough
			}
			last = r.Prefix
			routes = append(routes, map[string]any{"prefix": r.Prefix, "protocol": label(m, r.Protocol), "best": r.Best, "attributes": r.Attrs, "raw": r.Raw})
			raw = append(raw, r.Raw...)
			return nil
		})
		var birdErr *ctl.Err
		switch {
		case err == nil:
			answered++
		case errors.Is(err, errEnough):
			answered++
		case errors.As(err, &birdErr):
			// BIRD's own answer to a command: for the family a peer does not carry it is "no such table", which
			// is not a failure while the other family answers.
			if firstErr == nil {
				firstErr = err
			}
		default:
			// A timeout, a closed socket or a reply past the limit half way: what was read is a part of the
			// list, and it says so.
			cut = err
		}
		if truncated || cut != nil {
			break
		}
	}
	if cut != nil && answered == 0 && len(routes) == 0 {
		return nil, cut
	}
	if answered == 0 && cut == nil && firstErr != nil {
		return nil, firstErr
	}
	if after != "" && !seenAfter && !inAfter {
		return nil, recon.BadArg("after", "E-BIRD-3", "after: no route for %s was seen, so there is nowhere to continue from", after)
	}
	out := map[string]any{"command": strings.Join(cmds, " ; "), "reply": raw, "routes": routes, "truncated": truncated}
	if cut != nil {
		out["incomplete"], out["error"] = true, cut.Error()
	}
	if truncated && len(routes) > 0 {
		out["next-after"] = routes[len(routes)-1]["prefix"]
	}
	return out, nil
}

func birdName(path, id string) string {
	switch path {
	case routing.BGPPeerPath:
		return conf.Name("bgp", id)
	case routing.OSPFInstancePath:
		return conf.Name("ospf", id)
	case routing.RPKIPath:
		return conf.Name("rpki", id)
	}
	return ""
}

var masked = regexp.MustCompile(`(password|secret) "[^"]*"`)

func maskSecrets(s string) string { return masked.ReplaceAllString(s, `$1 "********"`) }

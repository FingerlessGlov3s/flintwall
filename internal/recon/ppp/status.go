package ppp

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	pschema "flintwall.org/flintwall/internal/schema/ppp"
	"flintwall.org/flintwall/internal/wan"
)

// DNSServerPath is where a session's learned DNS servers go (A-480).
const DNSServerPath = "/ip/dns/dynamic-server"

// RouteOwner is the owner named on a session's routes.
func RouteOwner(path, name string) string {
	return strings.TrimPrefix(path, "/interface/") + ":" + name
}

// Contribute implements wan.Contributor: a session's default routes, as dynamic rows of
// /ip/route and /ipv6/route, while the session has the protocol up. What the checks refused is kept for status and
// the peer-overlap alarm only from the running config's build (A-4003).
func (s *Subsystem) Contribute(b *wan.Build) {
	s.mu.Lock()
	type up struct {
		v4, v6   bool
		llremote string
		dns      []string
		local    string
		remote   string
	}
	refused := map[string][]string{}
	overlap := map[string]string{}
	defer func() {
		if !b.Running {
			return
		}
		s.mu.Lock()
		s.dnsRefused = refused
		s.peerOverlap = overlap
		s.mu.Unlock()
	}()
	ups := map[string]up{}
	running := map[string]bool{}
	// runningName is the interfaces a running client has, by name: a row that replaces a removed row's client
	// in one commit (A-5749) has no client of its own until the commit starts it, and its settings row is
	// wanted from that commit on, or the commit's own verify would want the interface's defaults.
	runningName := map[string]bool{}
	resolved := map[string]string{}
	for id, c := range s.clients {
		rec := s.rec.Clients[id]
		running[id] = c.pid != 0 || (rec != nil && rec.Current != nil)
		if running[id] {
			runningName[c.spec.Name] = true
		}
		if c.notes != nil {
			resolved[id] = c.notes["resolved-connect-to"]
		}
		if rec == nil || rec.Current == nil || c.att == nil {
			continue
		}
		ups[id] = up{v4: c.att.IPCP == "opened" && rec.Env["IPLOCAL"] != "", v6: c.att.IPv6CP == "opened" && rec.Env["LLREMOTE"] != "", llremote: rec.Env["LLREMOTE"],
			dns: []string{rec.Env["DNS1"], rec.Env["DNS2"]}, local: rec.Env["IPLOCAL"], remote: rec.Env["IPREMOTE"]}
	}
	s.mu.Unlock()
	for _, path := range []string{pschema.PPPoEPath, pschema.L2TPPath} {
		if b.Config == nil {
			return
		}
		for _, r := range b.Config.Rows(path) {
			if r.Get("disabled").Bool() {
				continue
			}
			u, ok := ups[r.ID]
			o := b.Registry().Object(path)
			get := func(f string) schema.Value {
				if v := r.Get(f); !v.IsZero() {
					return v
				}
				if fd := o.Field(f); fd != nil {
					return fd.DefaultValue()
				}
				// A setting this kind of client hasn't got: L2TP's IPv6 ones are fixed on, as on PPPoE by default.
				if f == "accept-ra" || f == "accept-ra-defrtr" || f == "ipv6-autoconf" {
					v, _ := schema.Bool.Normalize(true)
					return v
				}
				return schema.Value{}
			}
			name := r.Get("name").Str()
			owner := RouteOwner(path, name)
			if running[r.ID] || runningName[name] {
				settingsRow(b, r.ID, name, owner, get)
			}
			if dst := resolved[r.ID]; dst != "" && path == pschema.L2TPPath {
				underlayRow(b, r.ID, dst, owner, get)
			}
			if !ok {
				continue
			}
			// IPCP's servers, while IPCP is up, with use-peer-dns (A-480).
			// A server is held to the checks a lease's are (A-2014): not loopback, multicast, link-local
			// or the box's own address. What is left out is said in the client's status.
			own := configAddresses(b)
			if a, err := netip.ParseAddr(strings.TrimSpace(u.local)); err == nil {
				own = append(own, netip.PrefixFrom(a, a.BitLen()))
			}
			refused[r.ID] = nil
			// The peer's own address is on the interface as a host route. One inside a prefix the box has
			// takes that address from its network, as a lease's own subnet does.
			if a, err := netip.ParseAddr(strings.TrimSpace(u.remote)); err == nil && u.v4 {
				for _, o := range configAddresses(b) {
					if o.Addr().Is4() && o.Masked().Contains(a) {
						overlap[r.ID] = fmt.Sprintf("%s's peer calls itself %s, which %s %s, which the box has", name, a, wan.OverlapWord, o.Masked())
						break
					}
				}
			}
			if mode := get("use-peer-dns").Str(); u.v4 && mode != "no" {
				seen := map[string]bool{}
				for _, d := range u.dns {
					if strings.TrimSpace(d) == "" {
						continue
					}
					a, err := netip.ParseAddr(strings.TrimSpace(d))
					if err != nil || a.IsUnspecified() || seen[a.String()] {
						continue
					}
					if why := wan.ServerFault(a, own); why != "" {
						refused[r.ID] = append(refused[r.ID], fmt.Sprintf("DNS server %s: %s", a, why))
						continue
					}
					seen[a.String()] = true
					b.Row(DNSServerPath, fmt.Sprintf("ppp-%s-dns-%d", r.ID, len(seen)), owner,
						map[string]any{"address": a.String(), "interface": name, "exclusive": mode == "exclusively"})
				}
			}
			if u.v4 && get("add-default-route").Bool() {
				f := map[string]any{"dst-address": "0.0.0.0/0", "gateway": []any{name}, "distance": get("default-route-distance").Int(),
					"routing-table": get("default-route-table").Str()}
				if c := get("default-route-check").Str(); c != "" {
					f["check"] = c
				}
				if ps := get("default-route-pref-src").Str(); ps != "" {
					f["pref-src"] = ps
				}
				b.Row(ipfam.Route4, "ppp-"+r.ID+"-v4", owner, f)
			}
			if u.v6 && get("add-default-route6").Bool() {
				gw := strings.Split(u.llremote, "%")[0] + "%" + name
				f := map[string]any{"dst-address": "::/0", "gateway": []any{gw}, "distance": get("default-route6-distance").Int(),
					"routing-table": get("default-route6-table").Str()}
				if c := get("default-route6-check").Str(); c != "" {
					f["check"] = c
				}
				if ps := get("default-route6-pref-src").Str(); ps != "" {
					a, ok := ResolvePrefSrc(ps, b)
					if !ok {
						continue // it waits for its address
					}
					f["pref-src"] = a
				}
				b.Row(ipfam.Route6, "ppp-"+r.ID+"-v6", owner, f)
			}
		}
	}
}

// configAddresses are the box's own addresses: the config's /ip/address rows, and for a row taken from
// a prefix pool the address its piece gives, never the host part the config holds for it, which is not
// an address the box has (LIVEADDR-READERS-1).
func configAddresses(b *wan.Build) []netip.Prefix {
	var out []netip.Prefix
	if b == nil || b.Config == nil {
		return nil
	}
	for _, a := range ipfam.Addresses(b.Config) {
		if a.Get("disabled").Bool() || a.Get("from-pool").Str() != "" {
			continue
		}
		if p, err := netip.ParsePrefix(a.Get("address").Str()); err == nil {
			out = append(out, p)
		}
	}
	for _, pc := range wan.Pieces(b.Config, b.IDs, b.Pools) {
		if pc.Addr.IsValid() {
			out = append(out, pc.Addr)
		}
	}
	return out
}

// ResolvePrefSrc turns <interface>@<pool> into that interface's address from that pool now.
func ResolvePrefSrc(v string, b *wan.Build) (string, bool) {
	ifname, pool, ok := strings.Cut(v, "@")
	if !ok {
		return v, true
	}
	for _, pc := range wan.Pieces(b.Config, b.IDs, b.Pools) {
		if pc.Iface == ifname && pc.Pool == pool && pc.Addr.IsValid() {
			return pc.Addr.Addr().String(), true
		}
	}
	return "", false
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return []string{pschema.PPPoEPath, pschema.L2TPPath} }

// Status implements recon.StatusSource.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	out := s.status(row.ID, row.Get("name").Str(), row.Enabled(), row.Path())
	if row.Path() == pschema.L2TPPath {
		var c *schema.Config
		if e := row.Effective(); e != nil {
			c = e.Config
		}
		out["underlay-mode"] = pschema.UnderlayMode(row.Get, c)
	}
	return out, nil
}

func (s *Subsystem) status(id, name string, enabled bool, path string) map[string]any {
	now := s.now()
	s.mu.Lock()
	c := s.clients[id]
	var rec ClientRec
	if r := s.rec.Clients[id]; r != nil {
		rec = *r
		rec.Env = map[string]string{}
		for k, v := range r.Env {
			rec.Env[k] = v
		}
		if r.Current != nil {
			cur := *r.Current
			rec.Current = &cur
		}
	}
	var att Attempt
	state, next, attempt, boot := "", time.Time{}, 0, 0
	var notes map[string]string
	var stats LinkState
	if c != nil {
		if c.att != nil {
			att = *c.att
		}
		state, next, attempt, boot, notes, stats = c.state, c.next, c.attempt, c.boot, c.notes, c.stats
	}
	dnsRefused := slices.Clone(s.dnsRefused[id])
	s.mu.Unlock()
	out := map[string]any{"dns-offered": []string{}, "negotiated-options": []string{}, "reconnect-count": boot,
		"attempt": attempt, "last-disconnect-reason": "", "last-failure-reason": rec.LastFailure, "last-exit-status": rec.LastExit,
		"last-session-duration": rec.LastDuration, "last-down-for": rec.LastDownFor, "retry-state": "", "next-retry": ""}
	if rec.LastDisconnect != "" {
		out["last-disconnect-reason"] = rec.LastDisconnect + " at " + rec.LastDisconnectAt.UTC().Format(time.RFC3339)
	}
	switch {
	case !enabled:
		out["status"] = "disabled"
	case c == nil:
		out["status"] = "disconnected"
	case rec.Current != nil:
		out["status"] = "connected"
	case c.pid != 0:
		out["status"] = att.Status
	case state == "failed":
		out["status"] = "failed"
	case state == "waiting-for-interface":
		out["status"] = "waiting-for-interface"
	case state != "":
		out["status"] = "waiting"
	default:
		out["status"] = "disconnected"
	}
	if c != nil && c.pid == 0 && rec.Current == nil {
		out["retry-state"] = state
		if !next.IsZero() && state == "waiting" {
			out["next-retry"] = next.UTC().Format(time.RFC3339)
		}
	}
	off := func(use bool, st string) string {
		if !use {
			return "off"
		}
		if st == "" {
			return "initial"
		}
		return st
	}
	var live Live
	if c != nil {
		live = c.spec.Live
	}
	out["lcp-state"] = off(true, att.LCP)
	out["ipcp-state"] = off(live.UseV4 || c == nil, att.IPCP)
	out["ipv6cp-state"] = off(live.UseV6 || c == nil, att.IPv6CP)
	out["auth-method"] = att.Auth
	out["ppp-peer-name"] = att.PeerName
	out["encoding"] = att.Encoding
	if att.Options != nil {
		out["negotiated-options"] = att.Options
	}
	out["multilink"] = att.Multilink
	// The MRU negotiated, so only while LCP is open: 0 is no MRU, and a typed value that does not apply
	// is left out (A-3462).
	if att.LCP == "opened" {
		mru := att.OurMRU
		if mru == 0 {
			mru = 1500
		}
		out["mru"] = mru
	}
	if rec.Current != nil {
		out["active-links"] = 1
		out["uptime"] = max(0, int64(now.Sub(rec.Current.Started)/time.Second))
		e := rec.Env
		out["local-address"], out["remote-address"] = e["IPLOCAL"], e["IPREMOTE"]
		out["local-ipv6-address"], out["remote-ipv6-address"] = canonIP(e["LLLOCAL"]), canonIP(e["LLREMOTE"])
		out["local-ipv6-interface-id"], out["remote-ipv6-interface-id"] = interfaceID(e["LLLOCAL"]), interfaceID(e["LLREMOTE"])
		var dns []string
		for _, k := range []string{"DNS1", "DNS2"} {
			if e[k] != "" {
				dns = append(dns, e[k])
			}
		}
		if dns != nil {
			out["dns-offered"] = dns
		}
		if why := dnsRefused; len(why) > 0 {
			out["dns-refused"] = why
		}
		l := s.os.Link(name)
		if l.Exists {
			out["mtu"] = l.MTU
			out["rx-bytes"], out["tx-bytes"], out["rx-packets"], out["tx-packets"] = l.RxB, l.TxB, l.RxP, l.TxP
		} else {
			out["rx-bytes"], out["tx-bytes"] = stats.RxB, stats.TxB
		}
		if b, err := s.os.ReadFile(RTTFile(s.o.RunDir, name)); err == nil {
			if r, err := ParseRTT(b); err == nil {
				out["lcp-rtt"] = r.String()
			}
		}
		if path == pschema.PPPoEPath {
			out["ac-name"] = e["ACNAME"]
			if out["ac-name"] == "" {
				out["ac-name"] = att.ACName
			}
			mac := strings.ToLower(e["MACREMOTE"])
			out["ac-mac"] = mac
			sid := att.SessionID
			if n, ok := s.os.PPPoESessions()[mac]; ok {
				sid = n
			}
			if sid != 0 {
				out["session-id"] = sid
			}
		}
	}
	if path == pschema.PPPoEPath {
		svc := att.ServiceName
		if svc == "" {
			svc = att.OfferedSvc
		}
		out["service-name"] = svc
		out["ppp-max-payload"] = att.MaxPayload
		if att.MaxPayload == "" {
			out["ppp-max-payload"] = "none"
		}
		// Only a connected session has a payload that was honoured or not; before one, it is left out.
		if c != nil && rec.Current != nil {
			honoured := true
			want := c.spec.MTU
			if want == 0 {
				want = AutoMTU(s.os.Link(c.spec.Parent).MTU)
			}
			if m, ok := out["mtu"].(int); ok && want > 1492 && m < want {
				honoured = false
			}
			out["ppp-max-payload-honoured"] = honoured
		}
	}
	numbers := map[string]bool{"peer-port": true, "tunnel-local-port": true, "local-tunnel-id": true, "peer-tunnel-id": true,
		"local-session-id": true, "peer-session-id": true, "peer-receive-window": true}
	for k, v := range notes {
		if k == "tunnel-state" || k == "session-state" {
			continue
		}
		if _, ok := out[k]; ok && out[k] != "" {
			continue
		}
		if numbers[k] {
			// A number that does not parse is left out, not 0.
			if n, err := strconv.Atoi(v); err == nil {
				out[k] = n
			}
		} else {
			out[k] = v
		}
	}
	if path == pschema.L2TPPath {
		for _, k := range []string{"peer-host-name", "peer-vendor-name", "peer-firmware-revision", "peer-address", "tunnel-local-address",
			"peer-framing-caps", "peer-bearer-caps", "peer-protocol-version", "last-result-code", "last-error-code", "last-error-message", "resolved-connect-to", "underlay-route-state", "effective-max-mtu", "effective-max-mru"} {
			if _, ok := out[k]; !ok {
				out[k] = ""
			}
		}
		if c != nil {
			if d, ok := s.o.Dialers[KindL2TP].(interface{ Stats(string) map[string]any }); ok {
				for k, v := range d.Stats(name) {
					out[k] = v
				}
			}
		}
	}
	return out
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string {
	return []string{pschema.PPPoESessionPath, pschema.L2TPSessionPath}
}

// View implements recon.ViewSource: the session history, oldest first, the current one last.
func (s *Subsystem) View(_ context.Context, path string, q map[string]string) ([]map[string]any, error) {
	want := pschema.PPPoEPath
	if path == pschema.L2TPSessionPath {
		want = pschema.L2TPPath
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	var out []map[string]any
	ids := make([]string, 0, len(s.rec.Clients))
	for id := range s.rec.Clients {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		r := s.rec.Clients[id]
		c := s.clients[id]
		if c != nil && c.spec.Path != want {
			continue
		}
		if c == nil && r.Path != want {
			continue
		}
		if q["client"] != "" && q["client"] != r.Name {
			continue
		}
		list := append([]Session(nil), r.History...)
		if r.Current != nil {
			list = append(list, *r.Current)
		}
		for _, ses := range list {
			out = append(out, sessionRow(ses, now, want))
		}
	}
	return out, nil
}

func sessionRow(s Session, now time.Time, path string) map[string]any {
	end := now
	row := map[string]any{"client": s.Client, "started": s.Started.UTC().Format(time.RFC3339), "ended": "", "down-before": s.DownBefore,
		"end-reason": s.EndReason, "exit-status": s.ExitStatus, "local-address": s.LocalAddress, "remote-address": s.RemoteAddress,
		"local-ipv6-interface-id": s.LocalIfID, "prefix": s.Prefix, "auth-method": s.AuthMethod, "mtu": s.MTU, "mru": s.MRU,
		"rx-byte": s.RxByte, "tx-byte": s.TxByte, "attempts-before": s.AttemptsBefore, "first-failure-reason": s.FirstFailure}
	if !s.Ended.IsZero() {
		row["ended"] = s.Ended.UTC().Format(time.RFC3339)
		end = s.Ended
	}
	row["duration"] = Dur(end.Sub(s.Started))
	if path == pschema.PPPoEPath {
		row["ac-name"], row["ac-mac"], row["service-name"], row["session-id"] = s.ACName, s.ACMAC, s.ServiceName, s.SessionID
	} else {
		row["peer-host-name"], row["peer-address"], row["peer-port"], row["result-code"] = s.PeerHostName, s.PeerAddress, s.PeerPort, s.ResultCode
	}
	return row
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{pschema.PPPoEPath, pschema.L2TPPath} }

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if row == nil {
		return nil, recon.BadArg("selector", "E-PPP-11", "this needs a client")
	}
	s.mu.Lock()
	c := s.clients[row.ID]
	s.mu.Unlock()
	switch name {
	case "monitor":
		return s.status(row.ID, row.Get("name").Str(), row.Enabled(), path), nil
	case "reconnect":
		if c == nil {
			return nil, errNoClient
		}
		s.mu.Lock()
		pid := c.pid
		if pid != 0 {
			c.stopWhy = "operator"
		}
		c.next = s.now()
		s.mu.Unlock()
		if pid != 0 {
			s.os.Signal(pid, "term")
		}
		s.wakeClient(c)
		return map[string]any{"ok": true}, nil
	case "scan":
		if path != pschema.PPPoEPath {
			return nil, recon.ErrNoAction
		}
		timeout := 3 * time.Second
		if v, ok := args["timeout"].(float64); ok && v > 0 && v <= 30 {
			timeout = time.Duration(v * float64(time.Second))
		}
		offers, more, err := Scan(ctx, row.Get("interface").Str(), timeout)
		if err != nil {
			return nil, err
		}
		list := make([]any, 0, len(offers))
		for _, o := range offers {
			list = append(list, o)
		}
		return map[string]any{"offers": list, "more-answered": more}, nil
	case "test-mtu":
		if c == nil {
			return nil, errNoClient
		}
		st := s.status(row.ID, row.Get("name").Str(), row.Enabled(), path)
		if st["status"] != "connected" {
			return nil, recon.Refused("E-PPP-12", "there's no session to test")
		}
		dst := fmt.Sprint(st["remote-address"])
		if a, err := netip.ParseAddr(dst); err != nil || !a.Is4() || dst == "10.64.64.64" {
			dst = fmt.Sprint(st["remote-ipv6-address"]) + "%" + row.Get("name").Str()
		}
		mru, _ := st["mru"].(int)
		if mru == 0 {
			mru = 1500
		}
		res, err := TestMTU(ctx, row.Get("name").Str(), dst, mru)
		if err != nil {
			return nil, err
		}
		return res, nil
	}
	return nil, recon.ErrNoAction
}

// settingsRow gives the PPP interface its IPv6 settings as a dynamic row of
// /ipv6/settings/interface, so the subsystem that owns every interface's sysctls keeps what the
// client asks for, rather than putting its defaults back. The supervisor writes the same values
// itself as the interface appears, before IPv6CP opens. A configured row for the interface
// wins, and validation says so.
func settingsRow(b *wan.Build, id, name, owner string, get func(string) schema.Value) {
	for _, r := range b.Config.Rows("/ipv6/settings/interface") {
		if r.Get("interface").Str() == name {
			return
		}
	}
	ra := "0"
	if get("accept-ra").Bool() {
		ra = "2"
	}
	b.Row("/ipv6/settings/interface", "ppp-"+id+"-settings", owner, map[string]any{"interface": name, "accept-ra": ra,
		"accept-ra-defrtr": get("accept-ra-defrtr").Bool(), "autoconf": get("ipv6-autoconf").Bool()})
}

// underlayRow is an L2TP client's host route to its server, by its underlay, as a dynamic row of
// /ip/route or /ipv6/route, there for as long as the client is, across reconnects. Only with
// underlay-fallback=yes: a strict underlay's route is in its own managed table, which netdev
// keeps with the table's blackhole and rule (A-751).
func underlayRow(b *wan.Build, id, dst, owner string, get func(string) schema.Value) {
	gw, ui := get("underlay-gateway").Str(), get("underlay-interface").Str()
	if gw == "" && ui == "" || pschema.StrictUnderlay(get) {
		return
	}
	a, err := netip.ParseAddr(dst)
	if err != nil {
		return
	}
	hop := ui
	switch {
	case gw != "" && ui != "":
		hop = gw + "%" + ui
	case gw != "":
		hop = gw
	}
	b.Row(ipfam.RoutePathFor(a.String()), "ppp-"+id+"-underlay", owner, map[string]any{"dst-address": netip.PrefixFrom(a, a.BitLen()).String(),
		"gateway": []any{hop}, "routing-table": get("underlay-table").Str(), "distance": get("underlay-distance").Int()})
}

// HeldAddresses are the local IPv4 addresses the up sessions hold now, each with its interface name:
// what a literal in the config goes stale on (W-ADDR-1). A session that is down holds none.
func (s *Subsystem) HeldAddresses() map[netip.Addr]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[netip.Addr]string{}
	for id, c := range s.clients {
		rec := s.rec.Clients[id]
		if rec == nil || rec.Current == nil || c.att == nil || c.att.IPCP != "opened" {
			continue
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(rec.Env["IPLOCAL"])); err == nil {
			out[a] = rec.Env["IFNAME"]
		}
	}
	return out
}

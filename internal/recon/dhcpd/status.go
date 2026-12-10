package dhcpd

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/compile/kea"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/safefs"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
)

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{dhcpsrv.ServerPath, dhcpsrv.NetworkPath, dhcpsrv.LeasePath, dhcpsrv.OptionPath, dhcpsrv.ClassPath,
		dhcpsrv.SettingsPath, dhcpsrv.PoolPath, dhcpsrv.Server6Path, dhcpsrv.Lease6Path, dhcpsrv.Option6Path,
		dhcpsrv.Class6Path, dhcpsrv.Settings6Path}
}

func (s *Subsystem) served(id string) (kea.Served, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return kea.Served{}, false
	}
	st, ok := s.last.Servers[id]
	return st, ok
}

func (s *Subsystem) serves4(iface string) bool {
	for _, i := range s.interfaces4() {
		if i == iface {
			return true
		}
	}
	return false
}

func (s *Subsystem) interfaces4() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.last == nil {
		return nil
	}
	return append([]string(nil), s.last.Interfaces4...)
}

// probeEvery is other-server-probe from the running config: 0 for none.
func (s *Subsystem) probeEvery() time.Duration {
	s.mu.Lock()
	env := s.env
	s.mu.Unlock()
	if env == nil || env.Running == nil {
		return time.Hour
	}
	v := env.Running().Rows(dhcpsrv.SettingsPath)[0].Get("other-server-probe")
	if v.IsWord("none") {
		return 0
	}
	d, _ := schema.ParseDuration(v.Str())
	return d
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	switch row.Path() {
	case dhcpsrv.ServerPath, dhcpsrv.Server6Path:
		out := s.serverStatus(ctx, row)
		s.withoutFailedCounters(out, idx(familyOf(row.Path())), "pool-total", "pool-free", "declined-addresses", "reclaimed-leases", "allocation-failures", "dropped", "packets-received", "packets-sent",
			"solicits", "advertises", "requests", "replies", "renews", "rebinds", "releases", "declines", "info-requests",
			"discovers", "offers", "acks", "naks", "informs", "delegations-total", "delegations-free")
		return out, nil
	case dhcpsrv.NetworkPath:
		out := s.networkStatus(ctx, row)
		s.withoutFailedCounters(out, 0, "pool-total", "pool-free", "declined-addresses")
		return out, nil
	case dhcpsrv.LeasePath, dhcpsrv.Lease6Path:
		return s.staticStatus(row), nil
	case dhcpsrv.OptionPath, dhcpsrv.Option6Path:
		return s.optionStatus(row), nil
	case dhcpsrv.ClassPath, dhcpsrv.Class6Path:
		return s.classStatus(row), nil
	case dhcpsrv.PoolPath:
		return s.poolStatus(ctx, row), nil
	case dhcpsrv.SettingsPath:
		return s.daemonStatus(ctx, 4), nil
	case dhcpsrv.Settings6Path:
		return s.daemonStatus(ctx, 6), nil
	}
	return map[string]any{}, nil
}

func familyOf(path string) int {
	if strings.HasPrefix(path, "/ipv6/") {
		return 6
	}
	return 4
}

func (s *Subsystem) serverStatus(ctx context.Context, row schema.EffRow) map[string]any {
	family := familyOf(row.Path())
	st, ok := s.served(row.ID)
	out := map[string]any{"state": "disabled", "active-leases": 0, "pool-total": 0, "pool-free": 0,
		"declined-addresses": 0, "reclaimed-leases": 0, "allocation-failures": 0, "dropped": 0, "packets-received": 0, "packets-sent": 0, "last-event": ""}
	if ok {
		out["state"] = st.State
		if st.Why != "" {
			out["state"] = st.State + ": " + st.Why
		}
	}
	if _, up := s.procs[idx(family)].running(); ok && st.State == "running" && !up {
		out["state"] = "failed"
	}
	stats := s.statistics(ctx)[idx(family)]

	sum := func(name string) int64 {
		var n int64
		for _, sn := range st.Subnets {
			n += stats[fmt.Sprintf("subnet[%d].%s", sn.ID, name)]
		}
		return n
	}
	var nets []string
	for _, sn := range st.Subnets {
		nets = append(nets, fmt.Sprintf("%s (subnet %d)", sn.Prefix, sn.ID))
	}
	if nets == nil {
		nets = []string{}
	}
	s.leases.mu.Lock()
	out["last-event"] = s.leases.lastEvent[st.Name]
	s.leases.mu.Unlock()
	pfx := "pkt4"
	if family == 4 {
		out["networks"] = nets
		used := s.assigned(4, subnetIDs(st.Subnets), "address")
		out["pool-used"] = used
		out["active-leases"] = used
		out["pool-total"] = sum("total-addresses")
		out["pool-free"] = max(sum("total-addresses")-used, 0)
		out["declined-addresses"] = sum("declined-addresses")
		out["reclaimed-leases"] = sum("reclaimed-leases")
		out["allocation-failures"] = sum("v4-allocation-fail")
		out["lease-max-reached"] = false
		if v := row.Get("lease-max"); !v.IsWord("unlimited") && !v.IsZero() {
			for _, sn := range st.Subnets {
				if s.assigned(4, []uint32{sn.ID}, "address") >= v.Int() {
					out["lease-max-reached"] = true
				}
			}
		}
		for k, v := range map[string]string{"discovers": "discover-received", "offers": "offer-sent", "requests": "request-received", "acks": "ack-sent",
			"naks": "nak-sent", "releases": "release-received", "declines": "decline-received", "informs": "inform-received"} {
			out[k] = stats[pfx+"-"+v]
		}
		others := s.snoop.othersOn(st.Iface)
		if others == nil {
			others = []string{}
		}
		out["other-servers"] = others
	} else {
		pfx = "pkt6"
		out["prefixes"] = nets
		nas := s.assigned(6, subnetIDs(st.Subnets), "address")
		out["active-leases"] = nas
		out["pool-total"] = sum("total-nas")
		out["pool-free"] = max(sum("total-nas")-nas, 0)
		out["delegations-total"] = sum("total-pds")
		out["delegations-free"] = sum("total-pds") - sum("assigned-pds")
		out["declined-addresses"] = sum("declined-addresses")
		out["reclaimed-leases"] = sum("reclaimed-leases")
		out["allocation-failures"] = sum("v6-allocation-fail")
		dp := ""
		if st.Delegate.IsValid() {
			dp = st.Delegate.String()
			var ex []string
			for _, x := range st.Exclude {
				ex = append(ex, x.String())
			}
			if len(ex) > 0 {
				dp += ", less " + strings.Join(ex, ", ")
			}
		}
		out["delegate-prefix"] = dp
		var dels []string
		reg := 0
		for _, l := range s.leases.view() {
			if l.Family != 6 || l.Server != st.Name {
				continue
			}
			if l.Type == "registered" {
				reg++
			}
			if l.Type == "prefix" {
				dels = append(dels, fmt.Sprintf("%s to %s: %s", l.Address, firstNonEmpty(l.Router, "an unknown router"), firstNonEmpty(s.routes.stateOf(l.Address), "no route")))
			}
		}
		if dels == nil {
			dels = []string{}
		}
		out["delegations"] = dels
		out["registered-addresses"] = reg
		for k, v := range map[string]string{"solicits": "solicit-received", "advertises": "advertise-sent", "requests": "request-received", "replies": "reply-sent",
			"renews": "renew-received", "rebinds": "rebind-received", "releases": "release-received", "declines": "decline-received", "info-requests": "infrequest-received"} {
			out[k] = stats[pfx+"-"+v]
		}
	}
	out["packets-received"] = stats[pfx+"-received"]
	out["packets-sent"] = stats[pfx+"-sent"]
	out["dropped"] = stats[pfx+"-receive-drop"]
	return out
}

// subnetIDs are the Kea subnet ids of a server's subnets.
func subnetIDs(subs []kea.Subnet) []uint32 {
	var ids []uint32
	for _, sn := range subs {
		ids = append(ids, sn.ID)
	}
	return ids
}

// assigned counts the bound leases of a type in subnets, from the lease table: a count taken from the
// set can't go below zero. Kea's own assigned-addresses counter showed -3 once, which no set can.
func (s *Subsystem) assigned(family int, subnets []uint32, typ string) int64 {
	return countAssigned(s.leases.view(), family, subnets, typ)
}

func countAssigned(leases []Lease, family int, subnets []uint32, typ string) int64 {
	var n int64
	for _, l := range leases {
		if l.Family == family && l.State == "bound" && l.Type == typ && slices.Contains(subnets, l.SubnetID) {
			n++
		}
	}
	return n
}

func (s *Subsystem) networkStatus(ctx context.Context, row schema.EffRow) map[string]any {
	out := map[string]any{"server": "none", "subnet-id": 0, "pool-total": 0, "pool-used": 0, "pool-free": 0, "active-leases": 0, "declined-addresses": 0,
		"registered-names": 0, "name-conflicts": 0}
	s.mu.Lock()
	names := s.names
	s.mu.Unlock()
	if names != nil {
		out["registered-names"], out["name-conflicts"] = names.NetworkNames(row.Get("address").Str())
	}
	if id, ok := row.Effective().ID(schema.PoolDHCPSubnet, row.ID); ok {
		out["subnet-id"] = id
	}
	s.mu.Lock()
	last := s.last
	s.mu.Unlock()
	if last == nil {
		return out
	}
	stats := s.statistics(ctx)[0]
	for _, srv := range last.Servers {
		for _, sn := range srv.Subnets {
			if sn.Network != row.ID {
				continue
			}
			out["server"] = srv.Name
			total, used := stats[fmt.Sprintf("subnet[%d].total-addresses", sn.ID)], s.assigned(4, []uint32{sn.ID}, "address")
			out["pool-total"], out["pool-used"], out["pool-free"], out["active-leases"] = total, used, max(total-used, 0), used
			out["declined-addresses"] = stats[fmt.Sprintf("subnet[%d].declined-addresses", sn.ID)]
		}
	}
	return out
}

// leaseFields is a lease's status, in the catalogue's names.
func (s *Subsystem) leaseFields(l Lease, static bool) map[string]any {
	out := map[string]any{"status": l.State, "dynamic": !static, "active-address": l.Address, "active-mac-address": l.MAC,
		"active-server": l.Server, "host-name": l.Hostname, "classes": orEmpty(l.Classes), "last-seen": l.CLTT.UTC().Format(time.RFC3339),
		"interface": l.Iface, "relay-address": l.Relay, "active-aliases": []string{}}
	// A lease with no start recorded has no age: it is left out, not counted from the year 1.
	// Only the v4 lease declares an age.
	if l.Family == 4 && !l.Start.IsZero() {
		out["age"] = max(0, int64(time.Since(l.Start)/time.Second))
	}
	if exp := l.Expires(); exp.IsZero() {
		out["expires-after"] = schema.Unlimited
	} else {
		out["expires-after"] = time.Until(exp).Truncate(time.Second).String()
	}
	out["dns-name"], out["dns-state"] = "", ""
	s.mu.Lock()
	names := s.names
	s.mu.Unlock()
	if names != nil && l.Address != "" {
		out["dns-name"], out["dns-state"] = names.LeaseName(l)
	}
	if l.Family == 4 {
		out["active-client-id"] = l.ClientID
		out["lease-time"] = l.Valid
		out["active-agent-circuit-id"], out["active-agent-remote-id"] = l.CircuitID, l.RemoteID
		out["class-id"], out["user-class"], out["requested-options"] = "", "", []string{}
		if c, ok := s.snoop.client(l.MAC); ok {
			out["class-id"], out["user-class"], out["requested-options"] = c.VendorClass, c.UserClass, orEmpty(c.Requested)
			if l.Iface == "" {
				out["interface"] = c.Iface
			}
		}
	} else {
		out["type"], out["active-duid"], out["iaid"] = l.Type, l.DUID, l.IAID
		out["preferred-lifetime"], out["valid-lifetime"] = l.Preferred, l.Valid
		// router-alarm is always there, empty when there is nothing to say, as every declared status
		// field is (A-1697): a reader can't tell a field left out from one that was never read.
		out["router"], out["route-state"], out["router-alarm"] = l.Router, "", l.RouterNote
		if l.Type == "prefix" {
			out["route-state"] = s.routes.stateOf(l.Address)
		}
	}
	return out
}

func orEmpty(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func (s *Subsystem) staticStatus(row schema.EffRow) map[string]any {
	family := familyOf(row.Path())
	if l, ok := s.leaseOfRow(row.Effective(), family, row.ID); ok {
		out := s.leaseFields(l, true)
		out["active-aliases"] = orEmpty(strs(row.Get("aliases")))
		return out
	}
	out := s.leaseFields(Lease{Family: family, State: "waiting"}, true)
	out["age"], out["last-seen"], out["expires-after"] = "", "", ""
	if family != 4 {
		delete(out, "age")
	}
	if row.Get("block-access").Bool() {
		out["status"] = "blocked"
	}
	if row.Get("alias-mode").Str() == "always" {
		out["active-aliases"] = orEmpty(strs(row.Get("aliases")))
	}
	return out
}

func (s *Subsystem) optionStatus(row schema.EffRow) map[string]any {
	family := familyOf(row.Path())
	std := dhcpsrv.Std4
	if family == 6 {
		std = dhcpsrv.Std6
	}
	name := row.Get("name").Str()
	out := map[string]any{"raw-value": RawValue(row.Get("type").Str(), row.Get("array").Bool(), row.Get("value").Str()), "kea-name": ""}
	if row.Get("type").Str() == "auto" && (row.Get("space").Str() == "dhcp4" || row.Get("space").Str() == "dhcp6") {
		out["kea-name"] = std[int(row.Get("code").Int())]
	} else {
		out["kea-name"] = kea.OptionName(name)
	}
	var used []string
	e := row.Effective()
	paths := []string{dhcpsrv.NetworkPath, dhcpsrv.LeasePath, dhcpsrv.ClassPath}
	if family == 6 {
		paths = []string{dhcpsrv.Server6Path, dhcpsrv.Lease6Path, dhcpsrv.Class6Path}
	}
	for _, p := range paths {
		for _, r := range e.Rows(p) {
			for _, n := range strs(r.Get("dhcp-options")) {
				if n == name {
					used = append(used, p+" "+r.ID)
				}
			}
		}
	}
	out["used-by"] = orEmpty(used)
	return out
}

func (s *Subsystem) classStatus(row schema.EffRow) map[string]any {
	family := familyOf(row.Path())
	name := row.Get("name").Str()
	var used []string
	e := row.Effective()
	fields := map[string][]string{dhcpsrv.ServerPath: {"allowed-classes"}, dhcpsrv.PoolPath: {"classes"}, dhcpsrv.LeasePath: {"classes"}}
	if family == 6 {
		fields = map[string][]string{dhcpsrv.Server6Path: {"allowed-classes"}, dhcpsrv.Lease6Path: {"classes"}}
	}
	for p, fs := range fields {
		for _, r := range e.Rows(p) {
			for _, f := range fs {
				for _, n := range strs(r.Get(f)) {
					if n == name {
						used = append(used, p+" "+r.ID)
					}
				}
			}
		}
	}
	sort.Strings(used)
	n := 0
	for _, l := range s.leases.view() {
		for _, c := range l.Classes {
			if l.Family == family && c == kea.ClassName(name) {
				n++
			}
		}
	}
	s.mu.Lock()
	test := ""
	if s.last != nil {
		test = s.last.Classes[fmt.Sprintf("%d/%s", family, name)]
	}
	s.mu.Unlock()
	if test == "" {
		test = kea.ClassTest(row, family)
	}
	return map[string]any{"used-by": orEmpty(used), "active-leases": n, "kea-test": test}
}

func (s *Subsystem) poolStatus(ctx context.Context, row schema.EffRow) map[string]any {
	var total int64
	type rg struct{ a, b netip.Addr }
	var rs []rg
	for _, r := range strs(row.Get("ranges")) {
		a, b, ok := dhcpsrv.RangeBounds(r)
		if !ok {
			continue
		}
		rs = append(rs, rg{a, b})
		x, y := a.As4(), b.As4()
		total += int64(be32(y)) - int64(be32(x)) + 1
	}
	used, declined := 0, 0
	for _, l := range s.leases.view() {
		a, err := netip.ParseAddr(l.Address)
		if l.Family != 4 || err != nil {
			continue
		}
		for _, r := range rs {
			if !a.Less(r.a) && !r.b.Less(a) {
				if l.State == "declined" {
					declined++
				} else {
					used++
				}
			}
		}
	}
	return map[string]any{"total": total, "used": used, "available": total - int64(used) - int64(declined), "declined": declined}
}

func be32(b [4]byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

var versions sync.Map

func (s *Subsystem) version(family int) string {
	if v, ok := versions.Load(family); ok {
		return v.(string)
	}
	bin := s.o.Kea4
	if family == 6 {
		bin = s.o.Kea6
	}
	out, err := exec.Command(bin, "-v").Output()
	v := strings.TrimSpace(string(out))
	if err != nil {
		v = ""
	}
	versions.Store(family, v)
	return v
}

func (s *Subsystem) daemonStatus(ctx context.Context, family int) map[string]any {
	i := idx(family)
	p := s.procs[i]
	// What the daemon's own status-get gives is left out when it was not read, never 0 or empty beside running.
	out := map[string]any{"state": "stopped", "pid": 0, "config-hash": "", "version": s.version(family), "lease-file": s.o.Paths.LeaseFile(family), "config-file": ""}
	if b, err := safefs.ReadFile(p.confPath(), s.confLimit(i)); err == nil {
		out["config-file"] = string(b)
	}
	s.mu.Lock()
	out["last-error"] = s.lastErr[i]
	s.mu.Unlock()
	if family == 6 {
		out["server-duid"] = ""
		if b, err := safefs.ReadFile(filepath.Join(s.o.Paths.DataDir, "kea-dhcp6-serverid"), 4096); err == nil {
			out["server-duid"] = strings.TrimSpace(string(b))
		}
	}
	pid, up := p.running()
	if !up {
		if out["config-file"] != "" && s.lastErr[i] != "" {
			out["state"] = "failed"
		}
		return out
	}
	out["state"], out["pid"] = "running", pid
	ctl := Control{Socket: s.o.Paths.Socket(family)}
	c, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if st, err := ctl.Status(c); err == nil {
		out["uptime"], out["reloads"], out["multi-threading"] = st.Uptime, st.Reload, st.MultiThreading
		out["thread-pool-size"], out["packet-queue-size"] = st.ThreadPoolSize, st.QueueSize
		out["sockets"] = st.Sockets.Status
		if len(st.Sockets.Errors) > 0 {
			out["sockets"] = st.Sockets.Status + ": " + strings.Join(st.Sockets.Errors, "; ")
		}
	}
	if h, err := ctl.ConfigHash(c); err == nil {
		out["config-hash"] = h
	}
	return out
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string {
	return []string{dhcpsrv.ActivePath, dhcpsrv.Active6Path, dhcpsrv.HistoryPath, dhcpsrv.History6Path}
}

// View implements recon.ViewSource.
func (s *Subsystem) View(ctx context.Context, path string, q map[string]string) ([]map[string]any, error) {
	family := familyOf(path)
	var out []map[string]any
	match := func(m map[string]any, keys ...string) bool {
		for _, k := range keys {
			if want, ok := q[k]; ok && want != "" && fmt.Sprint(m[k]) != want {
				return false
			}
		}
		return true
	}
	switch path {
	case dhcpsrv.ActivePath, dhcpsrv.Active6Path:
		e := s.running()
		var sidx *staticIndex
		if e != nil {
			sidx = s.sidx.of(e)
		}
		if pr := recon.PageRequestFrom(ctx); pr != nil {
			return nil, s.activePage(family, sidx, q, pr)
		}
		// What is asked for is filtered before a lease's fields are built, and the answer is
		// held to ActiveViewMax: past it the view says so and asks for a narrower question or a
		// limit and a cursor.
		limit, asked := ActiveViewMax, false
		if v := q["limit"]; v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > ActiveViewMax {
				return nil, fmt.Errorf("%w: limit must be 1 to %d", recon.ErrViewTooBig, ActiveViewMax)
			}
			limit, asked = n, true
		}
		// The cursor is a place in the table's order, not a lease that has to still exist: a lease
		// that ended between two pages must not empty the next one.
		afterKey, skipping := leaseKey(family, q["after"]), q["after"] != ""
		want := func(key, got string) bool { return q[key] == "" || q[key] == got }
		matched := 0
		for _, l := range s.leases.view() {
			if l.Family != family || !want("server", l.Server) || !want("address", l.Address) || !want("mac-address", l.MAC) || !want("duid", l.DUID) {
				continue
			}
			if skipping {
				if l.Key() <= afterKey {
					continue
				}
				skipping = false
			}
			matched++
			if matched > limit {
				if asked {
					break
				}
				return nil, fmt.Errorf("%w: more than the %d leases listed at once; narrow them with server, address, mac-address or duid, or ask for limit and after", recon.ErrViewTooBig, ActiveViewMax)
			}
			static := sidx != nil && len(sidx.staticFor(l)) > 0
			m := s.leaseFields(l, static)
			m["address"], m["id"] = l.Address, l.Address
			out = append(out, m)
		}
	case dhcpsrv.HistoryPath, dhcpsrv.History6Path:
		at := time.Time{}
		if v := q["at"]; v != "" {
			// A time it cannot read is an error, not the whole history as if none was asked.
			var err error
			if at, err = time.Parse(time.RFC3339, v); err != nil {
				return nil, recon.BadArg("at", "E-DHCPD-13", "at must be a time such as 2026-01-02T15:04:05Z, not %q", v)
			}
		}
		for _, h := range s.leases.History() {
			if h.Family != family {
				continue
			}
			m := map[string]any{"address": h.Address, "host-name": h.Hostname, "server": h.Server, "start": h.Start.UTC().Format(time.RFC3339),
				"end": "", "end-reason": h.EndReason, "renewals": h.Renewals}
			if !h.End.IsZero() {
				m["end"] = h.End.UTC().Format(time.RFC3339)
			}
			if family == 4 {
				m["mac-address"], m["client-id"] = h.MAC, h.ClientID
			} else {
				m["type"], m["duid"], m["iaid"], m["router"] = h.Type, h.DUID, h.IAID, h.Router
			}
			if !match(m, "address", "mac-address", "duid", "server") {
				continue
			}
			if !at.IsZero() && (h.Start.After(at) || !h.End.IsZero() && h.End.Before(at)) {
				continue
			}
			out = append(out, m)
		}
	}
	if out == nil {
		out = []map[string]any{}
	}
	return out, nil
}

// activePage is the lease view for a caller that pages (the API): the cursor and the page's size are the
// caller's, held in the order of the paging contract (the address), so the view's own cap and its own cursor are
// not used. The leases are walked once and only the rows that can still be in the page are built (A-4021).
func (s *Subsystem) activePage(family int, sidx *staticIndex, q map[string]string, pr *recon.PageRequest) error {
	top, err := paging.NewTop(pr.Query, pr.Key)
	if err != nil {
		return err
	}
	want := func(key, got string) bool { return q[key] == "" || q[key] == got }
	matched := 0
	for _, l := range s.leases.view() {
		if l.Family != family || !want("server", l.Server) || !want("address", l.Address) || !want("mac-address", l.MAC) || !want("duid", l.DUID) {
			continue
		}
		matched++
		if pr.Query.Sort == "" && !top.WantsIdentity(l.Address) {
			continue
		}
		static := sidx != nil && len(sidx.staticFor(l)) > 0
		m := s.leaseFields(l, static)
		m["address"], m["id"] = l.Address, l.Address
		top.Add(m)
	}
	res := top.Result()
	res.Total = &matched
	pr.Result, pr.Done = res, true
	return nil
}

func (s *Subsystem) running() *schema.Effective {
	s.mu.Lock()
	env := s.env
	s.mu.Unlock()
	if env == nil || env.Running == nil {
		return nil
	}
	return env.Running()
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string {
	return []string{dhcpsrv.ServerPath, dhcpsrv.Server6Path, dhcpsrv.SettingsPath, dhcpsrv.Settings6Path, dhcpsrv.ActivePath,
		dhcpsrv.Active6Path, dhcpsrv.LeasePath, dhcpsrv.Lease6Path, dhcpsrv.NetworkPath}
}

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, row *schema.EffRow, selector string, args map[string]any) (map[string]any, error) {
	family := familyOf(path)
	ctl := Control{Socket: s.o.Paths.Socket(family)}
	up := func() error {
		if _, ok := s.procs[idx(family)].running(); !ok {
			return errNoKea
		}
		return nil
	}
	switch name {
	case "reregister":
		s.mu.Lock()
		names := s.names
		s.mu.Unlock()
		if names == nil {
			return nil, recon.Unavailable("E-DHCPD-1", "the resolver isn't running on this box, so there are no lease records")
		}
		if err := names.Reregister(ctx); err != nil {
			return nil, err
		}
		return map[string]any{"done": "lease records rebuilt"}, nil
	case "probe":
		if row == nil {
			return nil, recon.BadArg("selector", "E-DHCPD-2", "probe needs a server")
		}
		others, err := s.snoop.probe(ctx, row.Get("interface").Str(), s)
		if err != nil {
			return nil, err
		}
		return map[string]any{"other-servers": orEmpty(others)}, nil
	case "reclaim":
		if err := up(); err != nil {
			return nil, err
		}
		_, err := ctl.Call(ctx, "leases-reclaim", map[string]any{"remove": false})
		if err != nil {
			return nil, err
		}
		s.sync(ctx)
		return map[string]any{"done": "expired leases reclaimed"}, nil
	case "reset-statistics":
		if err := up(); err != nil {
			return nil, err
		}
		_, err := ctl.Call(ctx, "statistic-reset-all", nil)
		return map[string]any{"done": "statistics reset"}, err
	case "restart":
		p := s.procs[idx(family)]
		if err := p.stop(); err != nil {
			return nil, err
		}
		env := recon.ActionEnvFrom(ctx)
		if env == nil {
			return nil, recon.Unavailable("E-DHCPD-3", "no way to start Kea again")
		}
		if err := env.Reconcile(ctx, fmt.Sprintf("kea-dhcp%d restarted", family)); err != nil {
			return nil, err
		}
		return map[string]any{"done": fmt.Sprintf("kea-dhcp%d restarted", family)}, nil
	case "remove":
		if err := up(); err != nil {
			return nil, err
		}
		args := map[string]any{"ip-address": selector}
		cmd := "lease4-del"
		if family == 6 {
			cmd = "lease6-del"
			if p, err := netip.ParsePrefix(selector); err == nil {
				args = map[string]any{"ip-address": p.Addr().String(), "type": "IA_PD"}
			}
		}
		if _, err := ctl.Call(ctx, cmd, args); err != nil {
			return nil, err
		}
		s.sync(ctx)
		return map[string]any{"done": selector + " removed"}, nil
	case "make-static":
		return s.makeStatic(ctx, family, selector, args)
	case "import":
		return s.importLeases(ctx, family, args)
	case "export":
		out, err := s.exportLeases(family, args)
		if err != nil {
			return nil, err
		}
		format, _ := out["format"].(string)
		data, _ := out["data"].(string)
		ext, ct := map[string]string{"csv": "csv", "cli": "txt", "kea": "json"}[format], map[string]string{"csv": "text/csv", "cli": "text/plain", "kea": "application/json"}[format]
		return map[string]any{"file": recon.BytesFile(fmt.Sprintf("leases-v%d.%s", family, ext), ct, []byte(data), map[string]any{"format": format, "count": out["count"]})}, nil
	}
	return nil, recon.ErrNoAction
}

func (s *Subsystem) makeStatic(ctx context.Context, family int, selector string, args map[string]any) (map[string]any, error) {
	env := recon.ActionEnvFrom(ctx)
	if env == nil || env.Stage == nil {
		return nil, recon.BadArg("candidate", "E-DHCPD-5", "no candidate to add to")
	}
	cand, _ := args["candidate"].(string)
	var l Lease
	found := false
	for _, x := range s.leases.view() {
		if x.Family == family && x.Address == selector {
			l, found = x, true
		}
	}
	if !found {
		return nil, recon.BadArg("selector", "E-DHCPD-6", "no lease of %s", selector)
	}
	if l.Server == "" {
		return nil, recon.Refused("E-DHCPD-7", "this lease's server isn't one of the configured ones")
	}
	fields := map[string]any{"server": l.Server}
	path := dhcpsrv.LeasePath
	if family == 4 {
		if by, _ := args["by"].(string); by == "client-id" && l.ClientID != "" {
			fields["client-id"] = l.ClientID
		} else {
			fields["mac-address"] = l.MAC
		}
		fields["address"] = l.Address
	} else {
		path = dhcpsrv.Lease6Path
		fields["duid"] = l.DUID
		if l.Type == "address" {
			a := netip.MustParseAddr(l.Address).As16()
			for i := 0; i < 8; i++ {
				a[i] = 0
			}
			fields["address"] = netip.AddrFrom16(a).String()
		}
	}
	if h := l.Hostname; h != "" {
		if v, err := dhcpsrv.Hostname.Normalize(strings.TrimSuffix(h, ".")); err == nil {
			fields["host-name"] = v.Str()
		}
	}
	if err := env.Stage(cand, path, fields); err != nil {
		return nil, err
	}
	return map[string]any{"done": "added to candidate " + cand, "fields": fields}, nil
}

// rogueOff is whether the DHCPv4 server on an interface has rogue-detection=no (A-534): no probe
// and no alarm there, while status still lists what was seen.
func (s *Subsystem) rogueOff(iface string) bool {
	return rogueOffIn(s.running())[iface]
}

// ActiveViewMax is the most leases the active view answers at once.
const ActiveViewMax = 10000

// withoutFailedCounters leaves out the counters that come from Kea when the read of its statistics failed: a
// 0 would say nothing happened, and a trigger or a where on it would act on the stand-in.
func (s *Subsystem) withoutFailedCounters(out map[string]any, family int, keys ...string) {
	if !s.statsFailed(family) {
		return
	}
	for _, k := range keys {
		delete(out, k)
	}
}

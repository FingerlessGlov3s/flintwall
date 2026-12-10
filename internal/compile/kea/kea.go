// Package kea compiles the DHCP servers' rows into kea-dhcp4's and kea-dhcp6's configs. It's pure:
// what it needs from the kernel, such as an interface's addresses, comes in its Input.
package kea

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/dhcpsrv"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Paths say where Kea's files are. Kea 3.0 only takes sockets, lease files, scripts and the
// forensic log in directories it's told of, through its environment.
type Paths struct {
	HooksDir string // the hook libraries
	RunDir   string // control sockets, pid and lock files
	DataDir  string // lease files and the DHCPv6 DUID, on the state dataset
	LegalDir string // the forensic log
	// HookScript is what run_script runs for each lease event. Empty leaves lease events out.
	HookScript4, HookScript6 string
}

// Socket is a family's control socket.
func (p Paths) Socket(family int) string {
	return path.Join(p.RunDir, fmt.Sprintf("kea%d.sock", family))
}

// LeaseFile is a family's memfile.
func (p Paths) LeaseFile(family int) string {
	return path.Join(p.DataDir, fmt.Sprintf("kea-leases%d.csv", family))
}

// Addr is one address on an interface, with what's left of its lifetimes. Zero lifetimes are
// for ever.
type Addr struct {
	Prefix             netip.Prefix
	Preferred, Valid   time.Duration
	Deprecated, Static bool
}

// Input is everything the compiler needs.
type Input struct {
	Eff *schema.Effective
	// Addrs are each interface's addresses now. An interface not in it doesn't exist. Nil is a
	// dry run with no kernel, which takes every interface to exist with the config's addresses.
	Addrs map[string][]Addr
	Paths Paths
	// Pools resolves a /ipv6/pool's prefix by name, with what's left of its lifetimes. Nil knows
	// static pools only, from the config.
	Pools func(name string) (netip.Prefix, time.Duration, time.Duration, bool)
	// ProbeMAC is the other-server probe's client address, which kea-dhcp4 is told to drop.
	ProbeMAC string
}

// Served is what one server row became.
type Served struct {
	Family  int
	Name    string
	Iface   string
	State   string // running, waiting-for-interface, waiting-for-network, waiting-for-prefix, disabled
	Why     string
	Subnets []Subnet
	// Delegate is the prefix delegations come from now, for the route side.
	Delegate netip.Prefix
	// DelegateLen is the length a delegation is given out at, and Delegates says the server has a
	// delegate-pool at all (a prefix lease of a server with none is not one it made).
	DelegateLen int
	Delegates   bool
	Exclude  []netip.Prefix
}

// Subnet is one Kea subnet a server got.
type Subnet struct {
	ID     uint32
	Prefix netip.Prefix
	// Network is the /ip/dhcp-server/network row, for IPv4.
	Network string
	// Pools are the ranges handed out in it.
	Pools []string
}

// Output is the compiled configs, nil for a family with nothing to serve.
type Output struct {
	Config4, Config6 []byte
	Servers          map[string]Served // by row id
	// Classes are each class row's Kea test, by family and name, for status.
	Classes map[string]string
	// Interfaces are where each family's server listens.
	Interfaces4, Interfaces6 []string
}

// Compile builds both families' configs.
func Compile(in Input) (*Output, error) {
	out := &Output{Servers: map[string]Served{}, Classes: map[string]string{}}
	c4, err := compile4(in, out)
	if err != nil {
		return nil, err
	}
	if c4 != nil {
		if out.Config4, err = marshal(map[string]any{"Dhcp4": c4}); err != nil {
			return nil, err
		}
	}
	c6, err := compile6(in, out)
	if err != nil {
		return nil, err
	}
	if c6 != nil {
		if out.Config6, err = marshal(map[string]any{"Dhcp6": c6}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// marshal writes JSON with keys sorted and indented, so the same input gives the same bytes, and a
// person can read the file.
func marshal(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

type obj = map[string]any

func secs(v schema.Value) int64 { return dhcpsrv.Seconds(v) }

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// interfaceAddrs is an interface's addresses of one family, and whether the interface exists.
//
// The config's own addresses come first, as the commit being compiled is what puts them on, and the
// kernel may not have them yet. Of the kernel's, only those with lifetimes are added: what a
// prefix pool, a DHCP client or SLAAC gave. A permanent address the kernel has and the config
// doesn't is one this commit is about to take off.
func (in Input) interfaceAddrs(iface string, family int) ([]Addr, bool) {
	var out []Addr
	seen := map[netip.Prefix]bool{}
	for _, r := range ipfam.EffAddresses(in.Eff) {
		// An address taken from a prefix pool holds only its host part: the kernel has the real one.
		if r.Get("interface").Str() != iface || !r.Enabled() || r.Get("from-pool").Str() != "" {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && (p.Addr().Is4() == (family == 4)) {
			out = append(out, rowAddr(r, p))
			seen[p] = true
		}
	}
	if in.Addrs == nil {
		return out, true
	}
	all, ok := in.Addrs[iface]
	// An address taken from a pool is in the kernel as its pool's prefix with the row's host part.
	// It may be there with no lifetime of its own, which reads as static, and it isn't a static row
	// either: it's the pool's, with the pool's lifetimes. Left out, a server on a LAN numbered only
	// from a delegation had no subnet but the delegation's, and no addresses to give (T-DHCP6-3).
	var hosts []netip.Prefix // the rows' host parts, of pools that have a prefix now
	for _, r := range ipfam.EffAddresses(in.Eff) {
		if r.Get("interface").Str() != iface || !r.Enabled() || r.Get("from-pool").Str() == "" || family != 6 {
			continue
		}
		host, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil {
			continue
		}
		pool, pl, vl, static, found := in.delegatePrefix(r.Get("from-pool").Str())
		if !found || !pool.IsValid() {
			continue
		}
		hosts = append(hosts, host)
		for _, a := range all {
			if seen[a.Prefix] || !a.Prefix.Addr().Is6() || a.Prefix.Bits() != host.Bits() || !pool.Contains(a.Prefix.Addr()) || hostPart(a.Prefix.Addr()) != hostPart(host.Addr()) {
				continue
			}
			if a.Static && !static {
				a.Static, a.Preferred, a.Valid = false, pl, vl
				if pl <= 0 {
					a.Deprecated = true
				}
			}
			out = append(out, a)
			seen[a.Prefix] = true
		}
	}
	for _, a := range all {
		if a.Prefix.Addr().Is4() == (family == 4) && !a.Static && !seen[a.Prefix] {
			// A pool row's host part in a prefix none of the pools has now is a piece of a replaced
			// prefix, which stays until its valid lifetime ends with a preferred lifetime of 0 (A-227),
			// whether or not the kernel has caught up. It isn't given to clients: the ISP no longer
			// routes it here (T-DHCP6-3's second finding).
			if replacedPiece(a.Prefix, hosts) {
				a.Deprecated = true
			}
			out = append(out, a)
		}
	}
	return out, ok
}

// rowAddr is a config row's address with the row's own lifetimes. Most have none, and are static.
// One with a preferred lifetime of 0 is deprecated, and isn't served: that is the replaced piece of a
// pool the WAN layer keeps on the LAN for its hosts while it's valid (A-104, A-227), a dynamic row
// with no from-pool. Taken as static, it was a subnet ahead of the new piece, and was given out
// after the ISP had stopped routing it (T-DHCP6-3's third finding). A finite valid lifetime caps
// the subnet's as a delegation's does.
func rowAddr(r schema.EffRow, p netip.Prefix) Addr {
	a := Addr{Prefix: p, Static: true}
	life := func(name string) (time.Duration, bool) {
		v := r.Get(name)
		if v.IsZero() || v.IsWord("unlimited") {
			return 0, false
		}
		return time.Duration(v.Int()) * time.Second, true
	}
	pref, prefSet := life("preferred-lifetime")
	valid, validSet := life("valid-lifetime")
	if prefSet && pref == 0 {
		a.Deprecated = true
	}
	if validSet {
		a.Static, a.Valid = false, valid
		a.Preferred = valid
		if prefSet {
			a.Preferred = pref
		}
	}
	return a
}

// replacedPiece reports an address with a pool row's host part and length, which no pool has now.
// It's called only for addresses no pool's current prefix holds.
func replacedPiece(a netip.Prefix, hosts []netip.Prefix) bool {
	if !a.Addr().Is6() {
		return false
	}
	for _, h := range hosts {
		if h.Bits() == a.Bits() && hostPart(h.Addr()) == hostPart(a.Addr()) {
			return true
		}
	}
	return false
}

// hostPart is an IPv6 address's last 64 bits, which an address from a pool keeps from its row.
func hostPart(a netip.Addr) [8]byte {
	b := a.As16()
	return [8]byte(b[8:])
}

// lifetimes writes a server's or class's lifetimes in Kea's terms.
func lifetimes(o obj, r schema.EffRow, life, minF, maxF, prefix string) {
	if v := r.Get(life); !v.IsZero() && !v.IsWord("server") {
		o[prefix+"valid-lifetime"] = secs(v)
	}
	if v := r.Get(minF); !v.IsZero() && !v.IsWord("none") && !v.IsWord("server") {
		o[prefix+"min-valid-lifetime"] = secs(v)
	}
	if v := r.Get(maxF); !v.IsZero() && !v.IsWord("none") && !v.IsWord("server") {
		o[prefix+"max-valid-lifetime"] = secs(v)
	}
}

func timers(o obj, r schema.EffRow) {
	renew, rebind := r.Get("renew-time"), r.Get("rebind-time")
	if renew.IsWord("auto") || rebind.IsWord("auto") {
		o["calculate-tee-times"] = true
		o["t1-percent"] = fraction(r.Get("t1-percent").Int(), 10000)
		o["t2-percent"] = fraction(r.Get("t2-percent").Int(), 10000)
	} else {
		o["calculate-tee-times"] = false
	}
	if !renew.IsWord("auto") {
		o["renew-timer"] = secs(renew)
	}
	if !rebind.IsWord("auto") {
		o["rebind-timer"] = secs(rebind)
	}
}

// hexBytes is a Kea hex literal.
func hexBytes(b []byte) string {
	return "0x" + strings.ReplaceAll(dhcpsrv.FormatHex(b), ":", "")
}

func or(parts []string) string {
	if len(parts) == 1 {
		return parts[0]
	}
	return "(" + strings.Join(parts, " or ") + ")"
}

func and(parts []string) string {
	if len(parts) == 1 {
		return parts[0]
	}
	return "(" + strings.Join(parts, " and ") + ")"
}

// fraction is n/d as Kea's parser takes a real: always with a decimal point.
func fraction(n, d int64) json.Number {
	s := strconv.FormatFloat(float64(n)/float64(d), 'f', -1, 64)
	if !strings.Contains(s, ".") {
		s += ".0"
	}
	return json.Number(s)
}

// ClassName is a class row's name in Kea, kept apart from Kea's own and generated classes.
func ClassName(name string) string { return "fw-c-" + name }

// OptionName is a custom option's name in Kea.
func OptionName(name string) string { return "fw-o-" + name }

func sortedRows(rows []schema.EffRow, key string) []schema.EffRow {
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Get(key).Str() < rows[j].Get(key).Str() })
	return rows
}

func enabled(rows []schema.EffRow) []schema.EffRow {
	var out []schema.EffRow
	for _, r := range rows {
		if r.Enabled() {
			out = append(out, r)
		}
	}
	return out
}

func byName(rows []schema.EffRow) map[string]schema.EffRow {
	out := map[string]schema.EffRow{}
	for _, r := range rows {
		out[r.Get("name").Str()] = r
	}
	return out
}

func hooksLib(p Paths, name string) obj {
	return obj{"library": path.Join(p.HooksDir, "libdhcp_"+name+".so")}
}

func loggers(family int, s schema.EffRow, p Paths) []any {
	sev := map[string]string{"error": "ERROR", "warn": "WARN", "info": "INFO", "debug": "DEBUG"}[s.Get("log-level").Str()]
	if sev == "" {
		sev = "WARN"
	}
	name := fmt.Sprintf("kea-dhcp%d", family)
	// To a file of its own, rotated at 1 MiB, which status reads the last error from and the box's
	// logging takes in under topic dhcp. Kea 3.0 only writes a log file in KEA_LOG_FILE_DIR, the run
	// directory. Not to syslog: log4cplus's syslog appender looks the host's own name up in DNS as
	// it starts, and with no resolver answering Kea waits out every timeout before it serves.
	outputs := func() []any {
		return []any{obj{"output": path.Join(p.RunDir, name+".log"), "maxsize": 1 << 20, "maxver": 1, "flush": true}}
	}
	out := []any{obj{"name": name, "output-options": outputs(), "severity": sev, "debuglevel": 0}}
	if s.Get("log-dhcp").Bool() {
		for _, sub := range []string{"packets", "leases", "options", "alloc-engine"} {
			out = append(out, obj{"name": name + "." + sub, "output-options": outputs(), "severity": "INFO"})
		}
	} else if sev == "INFO" || sev == "DEBUG" {
		// Every packet is logged at info. Without log-dhcp they're kept out, whatever the level.
		for _, sub := range []string{"packets", "leases"} {
			out = append(out, obj{"name": name + "." + sub, "output-options": outputs(), "severity": "WARN"})
		}
	}
	return out
}

// globals are the settings both families share, from a settings row.
func globals(o obj, family int, s schema.EffRow, p Paths) {
	o["control-sockets"] = []any{obj{"socket-type": "unix", "socket-name": p.Socket(family)}}
	lfc := s.Get("lfc-interval")
	db := obj{"type": "memfile", "persist": true, "name": p.LeaseFile(family)}
	if lfc.IsWord("none") {
		db["lfc-interval"] = 0
	} else {
		db["lfc-interval"] = secs(lfc)
	}
	o["lease-database"] = db
	elp := obj{
		"max-reclaim-leases":      s.Get("max-reclaim-leases").Int(),
		"max-reclaim-time":        s.Get("max-reclaim-time").Int(),
		"unwarned-reclaim-cycles": s.Get("unwarned-reclaim-cycles").Int(),
	}
	if v := s.Get("reclaim-interval"); v.IsWord("none") {
		elp["reclaim-timer-wait-time"] = 0
	} else {
		elp["reclaim-timer-wait-time"] = secs(v)
	}
	if v := s.Get("flush-reclaimed-interval"); v.IsWord("none") {
		elp["flush-reclaimed-timer-wait-time"] = 0
	} else {
		elp["flush-reclaimed-timer-wait-time"] = secs(v)
	}
	if v := s.Get("hold-reclaimed-time"); v.IsWord("none") {
		elp["hold-reclaimed-time"] = 0
	} else {
		elp["hold-reclaimed-time"] = secs(v)
	}
	o["expired-leases-processing"] = elp
	o["decline-probation-period"] = secs(s.Get("decline-probation"))
	mt := obj{"enable-multi-threading": s.Get("multi-threading").Bool()}
	if s.Get("multi-threading").Bool() {
		if v := s.Get("thread-pool-size"); v.IsWord("auto") {
			mt["thread-pool-size"] = 0
		} else {
			mt["thread-pool-size"] = v.Int()
		}
		mt["packet-queue-size"] = s.Get("packet-queue-size").Int()
	}
	o["multi-threading"] = mt
	o["parked-packet-limit"] = s.Get("parked-packet-limit").Int()
	o["sanity-checks"] = obj{"lease-checks": s.Get("lease-checks").Str()}
	o["statistic-default-sample-count"] = s.Get("statistic-sample-count").Int()
	o["statistic-default-sample-age"] = secs(s.Get("statistic-sample-age"))
	o["store-extended-info"] = true
	o["reservations-in-subnet"] = true
	o["reservations-global"] = false
	o["ip-reservations-unique"] = true
	o["early-global-reservations-lookup"] = false
	o["loggers"] = loggers(family, s, p)
}

// hooks are the libraries a family loads, with what the settings and servers ask of them.
func hooks(family int, s schema.EffRow, p Paths, ping, bootp, lim bool) []any {
	out := []any{hooksLib(p, "lease_cmds"), hooksLib(p, "stat_cmds")}
	script := p.HookScript4
	if family == 6 {
		script = p.HookScript6
		out = append(out, hooksLib(p, "subnet_cmds"))
	}
	if script != "" {
		h := hooksLib(p, "run_script")
		h["parameters"] = obj{"name": script, "sync": false}
		out = append(out, h)
	}
	if ping {
		h := hooksLib(p, "ping_check")
		// Off box-wide, and on in each subnet whose server asks.
		h["parameters"] = obj{"enable-ping-check": false, "min-ping-requests": 1, "reply-timeout": 100, "ping-cltt-secs": 60, "ping-channel-threads": 0}
		out = append(out, h)
	}
	if bootp {
		out = append(out, hooksLib(p, "bootp"))
	}
	if lim {
		out = append(out, hooksLib(p, "limits"))
	}
	if s.Get("forensic-log").Bool() {
		h := hooksLib(p, "legal_log")
		params := obj{"path": p.LegalDir, "base-name": fmt.Sprintf("dhcp%d-forensic", family), "time-unit": "day", "count": 1}
		if v := s.Get("forensic-request-format").Str(); v != "" {
			params["request-parser-format"] = v
		}
		if v := s.Get("forensic-response-format").Str(); v != "" {
			params["response-parser-format"] = v
		}
		h["parameters"] = params
		out = append(out, h)
	}
	return out
}

// Settings returns a family's settings row.
func settingsRow(e *schema.Effective, family int) schema.EffRow {
	path := dhcpsrv.SettingsPath
	if family == 6 {
		path = dhcpsrv.Settings6Path
	}
	return e.Rows(path)[0]
}

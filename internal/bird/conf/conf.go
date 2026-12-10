// Package conf generates BIRD's configuration from an effective config. It's pure: the same input
// gives the same bytes, sorted and with no timestamps, and every symbol is made from a row's id
// (A-620), so an unrelated commit or a rename changes nothing BIRD sees (R-01). Secrets stay as
// {{secret:...}} references until the subsystem writes the file.
package conf

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/liveaddr"
	"flintwall.org/flintwall/internal/schema/routing"
)

// Protocol numbers of the kernel's route origins, as the shared model gives them.
const (
	ProtoStatic  = 4
	ProtoRA      = 9
	ProtoBird    = 12
	ProtoDHCP    = 16
	ProtoPPP     = 240
	ProtoAddon   = 241
	ProtoManaged = 242
	// TerminalMetric is a terminal route's, which BIRD must never learn.
	TerminalMetric = 4294967295
	// RankOSPF and RankBGP are the shared model's ranks, the last digit of the kernel metric.
	RankOSPF = 5
	RankBGP  = 6
	// MaxOSPFCost is the most an OSPF interface can cost, an HA standby's on every interface.
	MaxOSPFCost = 65535
)

// RouterIDRef is the placeholder for a router id made once on the box (A-621).
const RouterIDRef = "{{router-id}}"

// Input is what the generator reads.
type Input struct {
	E *schema.Effective
	// ChecksDown names /routing/check rows that are down now: a peer naming one is written
	// disabled (A-624).
	ChecksDown map[string]bool
	// PeerLinkLocal is each PPP interface's far end link-local address, for peer%<interface>.
	PeerLinkLocal map[string]string
	// AutoSource is the source address the kernel's route lookup gives for a neighbour, or the zero address when it has
	// none. A peer whose local-address is auto is written with it as BIRD's source address, so what the status shows
	// and what goes on the wire are the same address (BGP-AUTOSRC-1). Nil writes none.
	AutoSource func(neighbour netip.Addr) netip.Addr
	// LinkLocals are each interface's link-local addresses as the kernel has them, for the
	// preferred addresses of an interface with an HA VIP (devicePreferred).
	LinkLocals map[string][]string
	// AliasPrefixes is a firewall alias's prefixes, for a prefix list that names one.
	AliasPrefixes func(name string) []string
	// GracefulShutdown is on for A-359's wait before a planned reboot, restart or HA failover.
	GracefulShutdown bool
	// Standby is on while this box is an HA pair's standby (A-397): every OSPF instance is a stub
	// router and every OSPF interface costs the most there is, so neighbours send through the
	// active and keep a path through the standby. BGP is untouched: a dual-session peer runs on
	// both boxes with the VIP as next hop, and an active-only one is disabled through its row.
	Standby bool
	// ROSocket is the restricted control socket's path.
	ROSocket string
}

// Output is the generated config, and what the subsystem needs to know about it.
type Output struct {
	// Needed is false when nothing uses BIRD, so it isn't run at all.
	Needed bool
	// Global, Filters and Protocols are the file's three parts, in order. A change only in
	// Filters is applied with configure soft and reload filters.
	Global, Filters, Protocols string
	// Names maps each BIRD protocol's name to the row it came from, as path and id.
	Names map[string]Origin
	// Sessions maps each protocol to its generated block, so a change can say which sessions it
	// touches.
	Sessions map[string]string
	// Secrets counts the references to secrets the generator wrote, by reference. The subsystem
	// replaces no more than these.
	Secrets map[string]int
	// AutoSrc is the source address written for each auto peer's neighbour, by neighbour address; an empty value is a
	// neighbour that had none to give.
	AutoSrc map[string]string
	// Errors are what can't be generated: a commit error, never a different config.
	Errors []error
	// Skipped are fetched entries the generator left out because they don't fit what the config allows, one line
	// for each list: an alarm, not an error.
	Skipped []string
	// Lists is what each prefix list came to, by row id: its entries by family and the fetched ones left out.
	Lists map[string]ListInfo
}

// ListInfo is the size of a prefix list as generated.
type ListInfo struct {
	V4, V6, Skipped int
}

// Origin is where a protocol came from.
type Origin struct {
	Path, ID, Name string
}

// Text is the whole file.
func (o Output) Text() string { return o.Global + o.Filters + o.Protocols }

// Name is a BIRD symbol made from a row id.
func Name(prefix, id string) string { return prefix + "_" + strings.ToLower(id) }

type gen struct {
	in           Input
	e            *schema.Effective
	reg          *schema.Registry
	out          Output
	tables       map[string]uint32 // table ref (id or main) to kernel number
	used         map[uint32]map[int]bool
	filters      strings.Builder
	protos       strings.Builder
	chains       map[string]bool // chains already emitted, by name and family
	statics      []string
	placeholders int             // how many shared placeholder statics (not ROA ones) there are
	ph           map[placeholderKey]map[string]bool
	empty        map[string]bool // lists with no members of a kind: not defined, a row naming one gets false
}

// Generate makes BIRD's config.
func Generate(in Input) Output {
	g := &gen{in: in, e: in.E, reg: in.E.Registry, tables: map[string]uint32{"main": 254, "": 254}, used: map[uint32]map[int]bool{},
		chains: map[string]bool{}}
	g.out.Names = map[string]Origin{}
	g.out.Sessions = map[string]string{}
	g.tableNumbers()
	if !g.needed() {
		return g.out
	}
	g.out.Needed = true
	g.lists()
	g.bgp()
	g.ospf()
	g.bfd()
	g.rpki()
	g.placeholderStatics()
	g.out.Global = g.global()
	// fw_gshut heads the filters, not the daemon-wide part: turning graceful shutdown on or off
	// changes what the filters do, which configure applies by reloading them. In the daemon-wide
	// part it would restart BIRD, closing every session it was meant to drain.
	gs := 0
	if in.GracefulShutdown {
		gs = 1
	}
	g.out.Filters = fmt.Sprintf("define fw_gshut = %d;\n\n", gs) + g.finishGuards(g.filters.String())
	g.out.Protocols = g.tableDecls() + g.kernels() + strings.Join(g.statics, "") + g.protos.String()
	return g.out
}

func (g *gen) errorf(format string, a ...any) {
	g.out.Errors = append(g.out.Errors, fmt.Errorf(format, a...))
}

func (g *gen) rows(path string) []schema.EffRow {
	var out []schema.EffRow
	for _, r := range g.e.Rows(path) {
		if r.Enabled() {
			out = append(out, r)
		}
	}
	return out
}

func (g *gen) needed() bool {
	for _, p := range []string{routing.BGPPeerPath, routing.OSPFInstancePath, routing.BFDPath, routing.RPKIPath} {
		if len(g.rows(p)) > 0 {
			return true
		}
	}
	return false
}

func (g *gen) tableNumbers() {
	for _, r := range g.e.Rows(routing.Table.Path) {
		v := r.Get("table-id")
		if v.IsWord("auto") || v.IsZero() {
			if n, ok := g.e.ID(schema.PoolTable, r.ID); ok {
				g.tables[r.ID] = n
			}
			continue
		}
		g.tables[r.ID] = uint32(v.Int())
	}
}

// table names a BIRD table for a /routing/table ref and family, and records it as used.
func (g *gen) table(ref string, fam int) string {
	n, ok := g.tables[ref]
	if !ok {
		g.errorf("table %s has no number yet", ref)
		n = 254
	}
	if g.used[n] == nil {
		g.used[n] = map[int]bool{}
	}
	g.used[n][fam] = true
	return tableName(n, fam)
}

// TableName is BIRD's name for the kernel table with this number, in a family.
func TableName(n uint32, fam int) string { return tableName(n, fam) }

func tableName(n uint32, fam int) string {
	if n == 254 {
		return fmt.Sprintf("master%d", fam)
	}
	return fmt.Sprintf("t%d_%d", fam, n)
}

// TimeLayout is the strftime format BIRD prints the times the core parses (a protocol's since, the last reboot) in:
// local time with its offset, such as 2026-11-07 11:30:01+0000.
const TimeLayout = "%Y-%m-%d %H:%M:%S%z"

func (g *gen) global() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# Written by flintwalld from the running config. The next commit replaces it.")
	bird := g.e.Rows(routing.BirdPath)[0]
	w("router id %s;", g.routerID(bird.Get("router-id").Str()))
	w("hostname %s;", g.quote(bird.Get("hostname").Str()))
	// The two that are read back as times carry the zone's offset, so they read the same whatever zone BIRD or the core
	// started with (A-4102).
	w("timeformat protocol %q;", TimeLayout)
	w("timeformat route iso long;")
	w("timeformat base %q;", TimeLayout)
	w("timeformat log iso long;")
	w("graceful restart wait %d;", bird.Get("graceful-restart-wait").Int())
	w("watchdog warning %s;", birdDur(bird.Get("watchdog-warning")))
	if d := dur(bird.Get("watchdog-timeout")); d > 0 {
		w("watchdog timeout %d s;", int(d.Seconds()))
	}
	// Declaring a thread group drops BIRD's built-in ones, so worker says it's the default, and
	// express, which BFD runs in, is declared too. From 3.4.0's grammar: sysdep/unix/config.Y's
	// thread_group_start copies the built-in settings by the group's name, and only "DEFAULT bool"
	// sets new_config->default_thread_group; proto/bfd/config.Y refuses a config with no group
	// named express. Round 1's FATAL was "No default thread group configured".
	w("thread group worker {")
	w("\tthreads %d;", bird.Get("threads").Int())
	w("\tdefault yes;")
	for _, f := range [][2]string{{"thread-max-latency", "max latency"}, {"thread-min-time", "min time"}, {"thread-max-time", "max time"}, {"thread-wakeup-time", "wakeup time"}} {
		if v := bird.Get(f[0]); !v.IsZero() {
			w("\t%s %s;", f[1], birdDur(v))
		}
	}
	w("};")
	// BFD's group can't be named express: that's a keyword (bfd_proto_item's EXPRESS THREAD GROUP),
	// and a symbol named after one draws a warning (round 2). So it's fw_express, which the BFD
	// protocol names with "express thread group", and which takes the express defaults the guide
	// gives, as a group not named express starts from worker's: max latency 10 ms, min time 1 ms,
	// max time 10 ms, wakeup time 60 s.
	w("thread group fw_express {")
	w("\tthreads 1;")
	w("\tmax latency 10 ms;")
	w("\tmin time 1 ms;")
	w("\tmax time 10 ms;")
	w("\twakeup time 60 s;")
	w("};")
	w("log syslog all;")
	w("debug commands 1;")
	if d := words(bird.Get("debug")); len(d) > 0 {
		w("debug protocols { %s };", strings.Join(d, ", "))
	}
	if g.in.ROSocket != "" {
		w("cli %s { restrict; };", g.quote(g.in.ROSocket))
	}
	w("attribute int fw_tag;")
	// The ROA tables are always declared: an empty one costs nothing, and declaring them only with a cache or a ROA
	// made the first of either change the daemon-wide part, which restarts BIRD and every session. Named
	// fw_roa4 and fw_roa6: a table named roa4 was refused as a duplicate in round 2, as roa4 is also the net type's
	// keyword.
	w("roa4 table fw_roa4;")
	w("roa6 table fw_roa6;")
	w("")
	return b.String()
}

// tableDecls declares the routing tables the protocols use, by number so the order never depends on map iteration.
// They head the protocols part, not the daemon-wide one: BIRD adds and removes a table at a configure, so the first
// use of a table by a peer or instance, and the last, don't restart the daemon.
func (g *gen) tableDecls() string {
	var nums []uint32
	for n := range g.used {
		nums = append(nums, n)
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	var b strings.Builder
	for _, n := range nums {
		for _, fam := range []int{4, 6} {
			if g.used[n][fam] && n != 254 {
				fmt.Fprintf(&b, "ipv%d table %s;\n", fam, tableName(n, fam))
			}
		}
	}
	if b.Len() > 0 {
		b.WriteString("\n")
	}
	return b.String()
}

// routerID resolves /routing/bird router-id: as set, a loopback's IPv4 /32, or the box's own.
func (g *gen) routerID(v string) string {
	if v != "" && v != "auto" {
		return v
	}
	if a, ok := LoopbackRouterID(g.e.Config); ok {
		return a
	}
	return RouterIDRef
}

// LoopbackRouterID is the lowest IPv4 /32 on a loopback interface, for router id auto (A-621).
func LoopbackRouterID(c *schema.Config) (string, bool) {
	loops := map[string]bool{"lo": true}
	for _, r := range c.Rows("/interface/loopback") {
		loops[r.Get("name").Str()] = true
	}
	var best netip.Addr
	for _, r := range ipfam.Addresses(c) {
		if r.Get("disabled").Bool() || !loops[r.Get("interface").Str()] {
			continue
		}
		p, err := netip.ParsePrefix(r.Get("address").Str())
		if err != nil || !p.Addr().Is4() || p.Bits() != 32 || p.Addr().IsLoopback() {
			continue
		}
		if !best.IsValid() || p.Addr().Less(best) {
			best = p.Addr()
		}
	}
	if !best.IsValid() {
		return "", false
	}
	return best.String(), true
}

// kernels writes a device and direct protocol, and a kernel protocol per table and family in use.
func (g *gen) kernels() string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("protocol device device_main {")
	w("\tscan time 10;")
	b.WriteString(g.devicePreferred())
	w("}")
	w("")
	w("protocol direct direct_main {")
	w("\tvrf default;")
	w("\tipv4;")
	w("\tipv6;")
	w("\tcheck link yes;")
	w("}")
	w("")
	// The kernel protocols' filters: what Flintwall's writers put in the kernel comes in, with a
	// preference from its metric, and only BIRD's own routes go out, each with a metric.
	w("filter fw_kernel_import {")
	w("\tif krt_metric = %d then reject;", TerminalMetric)
	w("\tif krt_source = %d then reject;", ProtoManaged)
	w("\tif krt_source !~ [%d, %d, %d, %d, %d] then reject;", ProtoStatic, ProtoRA, ProtoDHCP, ProtoPPP, ProtoAddon)
	w("\tpreference = 1025 - 2 * (krt_metric / 1000);")
	w("\taccept;")
	w("}")
	w("")
	w("filter fw_kernel_export {")
	w("\tif source !~ [RTS_BGP, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2] then reject;")
	w("\tif !defined(krt_metric) then {")
	w("\t\tprint \"fw: no krt_metric on \", net, \" from \", proto;")
	w("\t\treject;")
	w("\t}")
	w("\taccept;")
	w("}")
	w("")
	byNum := map[uint32]schema.EffRow{}
	for _, r := range g.e.Rows(routing.Table.Path) {
		if n, ok := g.tables[r.ID]; ok {
			byNum[n] = r
		}
	}
	var nums []uint32
	for n := range g.used {
		nums = append(nums, n)
	}
	sort.Slice(nums, func(i, j int) bool { return nums[i] < nums[j] })
	for _, n := range nums {
		for _, fam := range []int{4, 6} {
			if !g.used[n][fam] {
				continue
			}
			name := fmt.Sprintf("kernel%d_%d", fam, n)
			w("protocol kernel %s {", name)
			w("\tipv%d {", fam)
			w("\t\ttable %s;", tableName(n, fam))
			w("\t\timport filter fw_kernel_import;")
			w("\t\texport filter fw_kernel_export;")
			w("\t};")
			w("\tkernel table %d;", n)
			w("\tlearn yes;")
			w("\tpersist yes;")
			w("\tmetric 0;")
			w("\tgraceful restart yes;")
			scan, mp, limit, buf := int64(20), false, int64(16), int64(8<<20)
			if r, ok := byNum[n]; ok {
				scan, mp, limit, buf = r.Get("scan-time").Int(), r.Get("multipath").Bool(), r.Get("multipath-limit").Int(), r.Get("netlink-rx-buffer").Int()
			}
			w("\tscan time %d;", scan)
			if mp {
				w("\tmerge paths yes limit %d;", limit)
			} else {
				w("\tmerge paths no;")
			}
			w("\tnetlink rx buffer %d;", buf)
			w("}")
			w("")
			g.out.Names[name] = Origin{Path: routing.Table.Path, Name: fmt.Sprint(n)}
		}
	}
	return b.String()
}

// Helpers.

// quote writes a string as a BIRD string literal. BIRD's strings have no escapes: a quote ends the
// string whatever precedes it, and a backslash is an ordinary character. So there is nothing to
// escape to, and a value with a quote or a control character (a newline above all, which would end
// the line and let a value write config of its own) is refused as a commit error and left out of
// what is written. Every field written here is limited by its schema; this holds
// if one ever is not.
func (g *gen) quote(s string) string {
	if HasPlaceholder(s) {
		g.errorf("a value with {{ can't be written into the BIRD config, as it would be filled in as a placeholder: %q", s)
		s = strings.ReplaceAll(s, "{{", "")
	}
	if bad := UnwritableInString(s); bad != "" {
		g.errorf("a value with %s can't be written into the BIRD config: %q", bad, s)
		s = strings.Map(func(r rune) rune {
			if isControl(r) || r == '"' {
				return -1
			}
			return r
		}, s)
	}
	return `"` + s + `"`
}

// UnwritableInString says what in s BIRD's string literal can't carry: "" when nothing, else a
// description for an error. A backslash is fine: it is written as it is.
func UnwritableInString(s string) string {
	switch {
	case strings.ContainsRune(s, '"'):
		return "a double quote"
	case strings.IndexFunc(s, isControl) >= 0:
		return "a control character or a line break"
	}
	return ""
}

func isControl(r rune) bool { return r < 0x20 || r == 0x7f || r >= 0x80 && r < 0xa0 }

// secret writes a secret's reference and counts it, so the subsystem replaces exactly the references
// the generator wrote and no others: a placeholder in free text or raw text is never a secret.
func (g *gen) secret(v schema.Value) string {
	if g.out.Secrets == nil {
		g.out.Secrets = map[string]int{}
	}
	g.out.Secrets[v.Str()]++
	return `"{{` + v.Str() + `}}"`
}

// HasPlaceholder is true when s holds the opening of a placeholder the subsystem fills in. Free text
// and raw text never may: it would be filled in as a secret or the router id.
func HasPlaceholder(s string) bool { return strings.Contains(s, "{{") }

func dur(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

// birdDur writes a duration in BIRD's form: whole seconds as s, otherwise ms.
func birdDur(v schema.Value) string {
	d := dur(v)
	if d%time.Second == 0 {
		return fmt.Sprintf("%d s", int64(d/time.Second))
	}
	return fmt.Sprintf("%d ms", int64(d/time.Millisecond))
}

func words(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, txt(it))
	}
	return out
}

// txt is a value as text: a string's own, or a number's digits, for a field that takes either.
func txt(v schema.Value) string {
	if s := v.Str(); s != "" {
		return s
	}
	return v.String()
}

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// famOf is 4 or 6 for an address or prefix.
func famOf(s string) int {
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4() {
			return 4
		}
		return 6
	}
	if a, err := netip.ParseAddr(strings.SplitN(s, "%", 2)[0]); err == nil && a.Is4() {
		return 4
	}
	return 6
}

// devicePreferred names this box's own addresses as BIRD's preferred ones on each interface with an
// HA VIP. BIRD takes the first address it learns of each kind as the interface's own, and a BIRD
// that starts on the active box learns the VIPs first, the kernel listing the newest first, and took
// them as the interface's own global and link-local (the lab, BIRD 3.4.0), which a BGP session's
// link-local next hop and source then followed away at a failover. OSPFv3 runs on every link-local,
// so this doesn't choose its (M12-7). An IPv4 VIP is a secondary address, which BIRD skips, so
// IPv4 needs nothing. The global is the first of the interface's own /ip/address rows that isn't a
// VIP, and the link-local the first of the kernel's that isn't one.
func (g *gen) devicePreferred() string {
	e := g.in.E
	if rows := e.Rows(schemaha.Path); len(rows) == 0 || rows[0].Get("disabled").Bool() {
		return ""
	}
	vips := map[string]map[netip.Addr]bool{}
	var ifs []string
	for _, r := range e.Rows(schemaha.VRRPPath) {
		if !r.Enabled() {
			continue
		}
		dev := r.Get("interface").Str()
		for _, f := range []string{"virtual-address", "virtual-address-extra"} {
			for _, it := range r.Get(f).Items() {
				p, err := netip.ParsePrefix(it.Str())
				if err != nil || !p.Addr().Is6() {
					continue
				}
				if vips[dev] == nil {
					vips[dev] = map[netip.Addr]bool{}
					ifs = append(ifs, dev)
				}
				vips[dev][p.Addr()] = true
			}
		}
	}
	sort.Strings(ifs)
	var b strings.Builder
	for _, dev := range ifs {
		var pref []string
		for _, r := range ipfam.EffAddresses(e) {
			// A pool's row still waiting holds only its host part: it is not an address yet.
			if r.Get("interface").Str() != dev || r.Get("disabled").Bool() || liveaddr.Waiting(r) {
				continue
			}
			if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && !vips[dev][p.Addr()] {
				pref = append(pref, p.Addr().String())
				break
			}
		}
		for _, s := range g.in.LinkLocals[dev] {
			if a, err := netip.ParseAddr(s); err == nil && a.IsLinkLocalUnicast() && !vips[dev][a.WithZone("")] {
				pref = append(pref, a.WithZone("").String())
				break
			}
		}
		if len(pref) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\tinterface %q {\n", dev)
		for _, a := range pref {
			fmt.Fprintf(&b, "\t\tpreferred %s;\n", a)
		}
		b.WriteString("\t};\n")
	}
	return b.String()
}

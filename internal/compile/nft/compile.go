// Package nft compiles the firewall's config into one nftables table. It's pure: everything it
// needs from outside, such as an interface's MTU or whether an alias has data, comes in Input, so
// tests, previews and dry runs run the same code as a real apply (R-05).
package nft

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"hash/fnv"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/schema/services"
)

// Table is the one table.
const (
	Family = "inet"
	Table  = "flintwall"
	// LogGroup is the nflog group for connection records. The operator's log-group can't be this.
	LogGroup = 65534
	// FirstPacket matches a connection's first packet only, which is what an accepted connection's
	// record logs. ct state new alone also holds for every later packet until a reply is seen, so
	// one-way UDP, or a flood to an allowed port, sent each packet whole to the connection log: the
	// throughput baseline measured small-packet forwarding fall from about 640 to 260 kpps, and the
	// reader wrote a record again, as a lost event, every few seconds for each such flow. A
	// connection is confirmed once its first packet leaves the last hook, so later packets have
	// the bit. A dropped first packet leaves its connection unconfirmed, so a retried attempt still
	// logs.
	FirstPacket = "ct state new ct status ! confirmed"
	// ToolChain is where a running tool opens a port to the box, such as /tool/bandwidth-server's
	// iperf3 (A-520). input jumps to it right after loopback. It's compiled empty, and the firewall
	// never rewrites it once it's there: what's in it is the running tool's one visible accept, put
	// there and taken out by the tool.
	ToolChain = "tool"
)

// ReturnPin is one interface whose replies go back the way they came (D-74).
type ReturnPin struct {
	Iface string
	Slot  uint32 // 1 to 31, in the connection mark's field
	Route uint32 // the routing mark, already in its field
	// Addr4 is its own address now, for an error this box makes about a connection.
	Addr4 string
	// Owns is what belongs to this WAN, which no other WAN may send from: its own global addresses
	// now, its routed prefixes and its delegated ones (A-1751).
	Owns []netip.Prefix
}

// AliasState is what the control plane knows of an alias's outside data.
type AliasState struct {
	// Disabled says its rules stop matching, whatever they are.
	Disabled    bool
	Unavailable bool // no usable data, so it can only make a rule deny more (D-38)
	Partial     bool // a nested alias with some members: an accept rule uses what it has
	// HostsOnly says every piece of data it lacks is a hostname with no answer and none kept, nothing
	// else: what a deny then does is the rule's own unresolved-hostname setting (A-2100).
	HostsOnly bool
	// Unresolved are those hostnames, its own and its members', for status.
	Unresolved []string
	Target      bool // a packet-path add targets it, so it has dynamic sets too
}

// Input is everything the compiler needs.
type Input struct {
	E *schema.Effective
	// Alias reports an alias's state. Nil means every alias has its data.
	Alias func(name string) AliasState
	// MTU reports an interface's MTU now, or 0 if it isn't here.
	MTU func(ifname string) int
	// Route reports which interface reaches an address, for a companion row.
	Route func(netip.Addr) string
	// Return lists pinned interfaces.
	Return []ReturnPin
	// Offload lists the flowtable's devices.
	Offload []string
	// ServicePorts overrides a dynamic service's ports, as set-ports left them.
	ServicePorts func(name string) ([]string, bool)
	// Zone and Now say what a row's time means: the box's zone, at its offset now. nft is run in UTC,
	// and the compiler writes UTC, so a change of offset is a change of text, and reloads what uses it.
	Zone *time.Location
	Now  time.Time
	// Stale are delegated prefixes being deprecated, and Own every prefix the pools hold now or
	// held, for RFC 7084 L-14: forwarded traffic from a stale prefix to anywhere but the box's own
	// prefixes gets an ICMPv6 unreachable, code 5, rather than going out to fail.
	Stale, Own []netip.Prefix
	// SkipHelpers are helper types left out for now, while reload-helper reloads their modules: nothing
	// may name an object of theirs then (A-408).
	SkipHelpers map[string]bool
	// ContainerEnds are containers' host ends that exist now, each getting its container-source
	// chain. Nil works them out from config for the check-probe rows, and makes no chain.
	ContainerEnds []ContainerEnd
	// Addons are the installed addons' uids and grants, whose traffic goes through a chain each.
	Addons []AddonNet
	// HAPeer is the HA peer's own addresses on its VRRP interfaces, IPv4 and IPv6 link-local, as its
	// heartbeat last said: the vrrp rows take adverts from them only. Nil, or nothing heard yet,
	// leaves IPv4 to the interface's subnets and IPv6 to fe80::/10, so a pair can find each other.
	HAPeer func() (v4, v6 []string)
}

// StaleCounter counts what L-14's rule rejects.
const StaleCounter = "dhcp6-stale-source"

// Set is one named set.
type Set struct {
	Name     string
	Type     string
	Flags    string
	Timeout  string
	Elements []string // what the compiler knows. Empty for what the control plane fills
	// Alias is the alias this set belongs to, and Family its family, for a set the control plane
	// fills through netlink. Static sets have no Alias.
	Alias  string
	Family int
	// Dyn is the packet path's: never filled, flushed or compared.
	Dyn bool
	// Size is a packet path's set's size, DynSetSize if 0. It goes in the set's name where it can
	// change, as a set that's there is never declared again.
	Size int
}

// Decl is the set's declaration, for the listing.
// DynSetSize is how many addresses a rule can add to one alias, on each family (W-FW-19).
const DynSetSize = 65536

// OffloadRecords4 and OffloadRecords6 hold, for each offloaded flow, its conntrack id, its original
// source and the interfaces its packet came in and went out on as it was offloaded (A-2104). A full
// set records nothing more, and a flow with no record ends on any zone change of its pair.
const (
	OffloadRecords4   = "offrec_v4"
	OffloadRecords6   = "offrec_v6"
	OffloadRecordSize = 65536
)

func (s *Set) Decl() string {
	b := "type " + s.Type + ";"
	if strings.HasPrefix(s.Type, "typeof ") {
		b = s.Type + ";"
	}
	if s.Flags != "" {
		b += " flags " + s.Flags + ";"
	}
	if s.Dyn {
		// What a rule adds is what a stranger can send. IPv6 sources alone would be no limit at all.
		size := DynSetSize
		if s.Size > 0 {
			size = s.Size
		}
		b += fmt.Sprintf(" size %d;", size)
	}
	if s.Timeout != "" {
		b += " timeout " + s.Timeout + ";"
	}
	return b
}

// Rule is one line of a chain.
type Rule struct {
	Text string // everything after "add rule inet flintwall <chain> ", with its comment
	Tag  string // the comment
	// Folded is the lines a rule map stands for (A-769), in order, as they'd be without it: what
	// the map does, said line by line, for a compile view or a test to read. Nothing loads them.
	Folded []Rule
	// fold is how this line goes in a port forwards' map, if it can (A-819)
	fold *foldable
}

// Chain is one chain. Base is its "type ... hook ...;" for a base chain.
type Chain struct {
	Name  string
	Base  string
	Rules []Rule
}

// Hash covers everything that decides what the kernel should hold for this chain.
func (c *Chain) Hash() string {
	h := sha256.New()
	h.Write([]byte(c.Base + "\n"))
	for _, r := range c.Rules {
		h.Write([]byte(r.Text + "\n"))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Meta says what a log prefix means, at the time it was compiled, so a record keeps what was true.
type Meta struct {
	Kind     string // rule, nat, dnat, snat, mangle, default, implicit
	RowID    string
	Name     string
	From, To string
	Verdict  string // accepted, dropped or rejected, where it decides one
	Both     bool   // an end record is wanted too
	Mark     string // a mangle row's name of the mark it sets
	MarkKind string
}

// Output is a compiled table.
type Output struct {
	Sets       []Set
	Counters   []string
	Chains     []*Chain
	Flowtable  []string
	FTCounter  bool
	FTPriority int
	Log        map[string]Meta // by the prefix a rule logs
	// RowPairs and Expansions say where each row of /firewall/rule went.
	RowPairs   map[string][]string
	Expansions map[string]int
	// RowFamily is each row's effective family.
	RowFamily map[string]string
	// LimitRefused is each row of /firewall/rule that refuses what its full limit set has no room for, by id and name (A-3160).
	LimitRefused map[string]string
	// Unresolved says, for each row of /firewall/rule that names an alias holding a hostname with no
	// answer, which way the row went for it: matching nothing for the name or everything (A-2100).
	Unresolved map[string][]string
	// ZoneNums is each enabled zone's number in the connection mark.
	ZoneNums map[string]uint32
	// ZoneIfs is each enabled zone's interfaces, so a purge can tell which interfaces moved (A-2104).
	ZoneIfs map[string][]string
	// Implicit counts each pair's implicit rows.
	Implicit map[string]int
	// PairRules counts each pair's operator rules.
	PairRules map[string]int
	// PairMarks is each pair chain's zone numbers, as its connections are marked.
	PairMarks map[string]uint32
	// Warnings are things the compiler had to leave out, each with a reason.
	Notes []string
	// TZOffset is the zone's offset from UTC, in seconds, that rows using time were written for, and
	// TimeRows says there are some, so a change of offset has to reload them.
	TZOffset int
	TimeRows bool
	// Timeouts is each timeout policy object's body, by its name.
	Timeouts map[string]string
	// Helpers is each ct helper object's body, by its name.
	Helpers map[string]string
	// NPTProxy is each nptv6 row with proxy-ndp, whose addresses the control plane answers for.
	NPTProxy []NPTProxy
	// ARP is the arp table's quiet row for the virtual-MAC macvlans, nil with none (A-3110).
	ARP *ARPQuiet
}

// Chain returns a chain by name.
func (o *Output) Chain(name string) *Chain {
	for _, c := range o.Chains {
		if c.Name == name {
			return c
		}
	}
	return nil
}

// Text is the whole table as one transaction, which is what the compile view shows and what a full
// apply loads. A partial apply sends these same lines, for the objects that changed.
func (o *Output) Text() string {
	var b strings.Builder
	b.WriteString(TablePrefix())
	for i := range o.Sets {
		o.Sets[i].Write(&b)
	}
	for _, c := range o.Counters {
		b.WriteString(o.ObjectLine(c))
	}
	o.WriteFlowtable(&b)
	for _, c := range o.Chains {
		WriteChainDecl(&b, c)
	}
	for _, c := range o.Chains {
		WriteChainRules(&b, c)
	}
	// The arp table, with a virtual MAC: ARP is outside the inet table's hooks (A-3110).
	b.WriteString(o.ARPText())
	return b.String()
}

// TablePrefix makes sure the table exists.
func TablePrefix() string { return "add table " + Family + " " + Table + "\n" }

// CounterLine adds a counter, leaving one that exists alone, with its numbers.
// A quota is kept with the counters, as "quota:<name>", its size the name's last part, so a new
// size is a new object and starts again, and what's used survives a chain being reloaded.
func CounterLine(name string) string {
	if q, ok := strings.CutPrefix(name, "quota:"); ok {
		size := q[strings.LastIndex(q, "_")+1:]
		return "add quota " + Family + " " + Table + " " + q + " { until " + size + " bytes }\n"
	}
	return "add counter " + Family + " " + Table + " " + name + "\n"
}

// ObjectLine adds a counter, a quota or a timeout policy. A timeout policy is kept with the counters
// as "ct-timeout:<name>", its name holding a hash of what it says, so a change is a new object: the
// kernel can't change one in place, or delete one a rule names (A-171).
func (o *Output) ObjectLine(name string) string {
	if t, ok := strings.CutPrefix(name, "ct-timeout:"); ok {
		return "add ct timeout " + Family + " " + Table + " " + t + " " + o.Timeouts[t] + "\n"
	}
	if h, ok := strings.CutPrefix(name, "ct-helper:"); ok {
		return "add ct helper " + Family + " " + Table + " " + h + " " + o.Helpers[h] + "\n"
	}
	return CounterLine(name)
}

// DeleteCounterLine removes a counter, a quota, a timeout policy or a helper.
func DeleteCounterLine(name string) string {
	if h, ok := strings.CutPrefix(name, "ct-helper:"); ok {
		return "delete ct helper " + Family + " " + Table + " " + h + "\n"
	}
	if q, ok := strings.CutPrefix(name, "quota:"); ok {
		return "delete quota " + Family + " " + Table + " " + q + "\n"
	}
	if t, ok := strings.CutPrefix(name, "ct-timeout:"); ok {
		return "delete ct timeout " + Family + " " + Table + " " + t + "\n"
	}
	return "delete counter " + Family + " " + Table + " " + name + "\n"
}

// TimeoutObject is a timeout policy as its nft object: the name, the body, and what it's for.
type TimeoutObject struct {
	Name, Body, Proto string
	Fam               int // 0 for both
}

// TimeoutObjectFor compiles one policy row.
func TimeoutObjectFor(c *schema.Config, pol schema.Row) TimeoutObject {
	proto := fw.Get(&fw.CTTimeout, pol, "protocol").Str()
	l3, fam := "inet", 0
	switch fw.Get(&fw.CTTimeout, pol, "l3proto").Str() {
	case "ipv4":
		l3, fam = "ip", 4
	case "ipv6":
		l3, fam = "ip6", 6
	}
	var states []string
	for _, v := range fw.TimeoutValues(c, pol) {
		states = append(states, fmt.Sprintf("%s: %d", v.State.NFT, v.Seconds))
	}
	body := fmt.Sprintf("{ protocol %s; l3proto %s; policy = { %s }; }", proto, l3, strings.Join(states, ", "))
	sum := sha256.Sum256([]byte(body))
	return TimeoutObject{Name: "ctt_" + pol.Get("name").Str() + "_" + hex.EncodeToString(sum[:4]), Body: body, Proto: proto, Fam: fam}
}

// timeouts returns the objects a list of policy names compiles to, registering each. A name that's
// missing or disabled sets nothing, which lint says.
func (c *compiler) timeouts(names []schema.Value) []TimeoutObject {
	var out []TimeoutObject
	for _, it := range names {
		pol, ok := fw.TimeoutPolicy(c.c, it.Str())
		if !ok || c.off(fw.TimeoutPath, pol) {
			continue
		}
		o := TimeoutObjectFor(c.c, pol)
		c.counters["ct-timeout:"+o.Name] = true
		c.out.Timeouts[o.Name] = o.Body
		out = append(out, o)
	}
	return out
}

// timeoutStmts is what sets a rule's timeouts, for a line of this family: 0 is both, and then a
// policy of one family needs a line of its own (see compileRule).
func timeoutStmts(objs []TimeoutObject, fam int) string {
	var b strings.Builder
	for _, o := range objs {
		if o.Fam == 0 || o.Fam == fam {
			fmt.Fprintf(&b, "ct timeout set %q ", o.Name)
		}
	}
	return b.String()
}

func needsFamilyLines(objs []TimeoutObject) bool {
	return slices.ContainsFunc(objs, func(o TimeoutObject) bool { return o.Fam != 0 })
}

// quota names a rule's quota object, of this size.
func (c *compiler) quota(id string, size int64) string {
	name := fmt.Sprintf("q_%s_%d", id, size)
	c.counters["quota:"+name] = true
	return `quota name "` + name + `"`
}

// Write declares a set, and for one the compiler owns, replaces its elements.
func (s *Set) Write(b *strings.Builder) {
	fmt.Fprintf(b, "add %s %s %s %s { %s }\n", s.Kind(), Family, Table, s.Name, s.Decl())
	if s.Alias != "" || s.Dyn {
		return
	}
	fmt.Fprintf(b, "flush %s %s %s %s\n", s.Kind(), Family, Table, s.Name)
	if len(s.Elements) > 0 {
		fmt.Fprintf(b, "add element %s %s %s { %s }\n", Family, Table, s.Name, strings.Join(s.Elements, ", "))
	}
}

// CheckText is the table for nft -c, in a network namespace of its own, so nft has nothing of the kernel's
// to load: with a large alias loaded, checking beside it took 500 MiB and 8 seconds. The sets it refers
// to are declared here, and their contents aren't what's being checked. That namespace has none of
// the box's interfaces, so the flowtable is checked with no devices.
func (o *Output) CheckText() string {
	c := *o
	if len(o.Flowtable) > 0 {
		ctr := ""
		if o.FTCounter {
			ctr = " counter;"
		}
		c.Flowtable = nil
		text := c.Text()
		ft := fmt.Sprintf("add flowtable %s %s ft { hook ingress priority %d;%s }\n", Family, Table, o.FTPriority, ctr)
		return strings.Replace(text, TablePrefix(), TablePrefix()+ft, 1)
	}
	return c.Text()
}

// WriteFlowtable adds the flowtable, if there is one.
func (o *Output) WriteFlowtable(b *strings.Builder) {
	if len(o.Flowtable) == 0 {
		return
	}
	ctr := ""
	if o.FTCounter {
		ctr = " counter;"
	}
	fmt.Fprintf(b, "add flowtable %s %s ft { hook ingress priority %d; devices = { %s };%s }\n", Family, Table, o.FTPriority, strings.Join(o.Flowtable, ", "), ctr)
}

// WriteChainDecl adds a chain, so a rule anywhere can jump to it.
func WriteChainDecl(b *strings.Builder, c *Chain) {
	if c.Base != "" {
		fmt.Fprintf(b, "add chain %s %s %s { %s }\n", Family, Table, c.Name, c.Base)
	} else {
		fmt.Fprintf(b, "add chain %s %s %s\n", Family, Table, c.Name)
	}
}

// WriteChainRules replaces a chain's rules.
func WriteChainRules(b *strings.Builder, c *Chain) {
	fmt.Fprintf(b, "flush chain %s %s %s\n", Family, Table, c.Name)
	for _, r := range c.Rules {
		fmt.Fprintf(b, "add rule %s %s %s %s\n", Family, Table, c.Name, r.Text)
	}
}

type compiler struct {
	// rowOff caches off.
	rowOff         map[string]map[string]bool
	in             Input
	e              *schema.Effective
	c              *schema.Config
	out            *Output
	sets           map[string]*Set
	counters       map[string]bool
	limitKeys      map[string]string // a rule limit set's key text, for the line that counts what it has no room for
	chains         map[string]*Chain
	zones          []string
	zoneIfs        map[string][]string
	zoneNum        map[string]uint32
	settings       schema.Row
	logRate        string
	connlog        bool
	denied         bool
	manglelog      bool
	sendBoth       bool
	noise          []string
	aliasRow       map[string]schema.Row
	targets        map[string]bool
	ownRows        map[string]bool
	pairRules      map[fw.Pair][]placed
	pairCompanions map[fw.Pair][]schema.Row
	pairTimeouts   map[fw.Pair][]TimeoutObject
	// staticSvc is the service sets whose elements are all the compiler's, which a rule map can
	// hold (A-769); a service with an owner's ports changes without a compile.
	staticSvc map[string]bool
	// vmacs is each parent interface's virtual-MAC macvlans, the one answer every interface match
	// asks (A-3173). Read once, at the start of a compile.
	vmacs map[string][]string
}

// Compile builds the table. An error here is a bug or a config lint should have refused, and it
// stops the commit.
func Compile(in Input) (out *Output, err error) {
	// Fail closed: a config the compiler can't read (a row that validation would have refused, reaching it
	// first through a check that compiles a candidate) is an error and never a crash.
	defer func() {
		if p := recover(); p != nil {
			out, err = nil, fmt.Errorf("the firewall can't be compiled from this config: %v", p)
		}
	}()
	c := &compiler{
		ownRows: map[string]bool{},
		in:      in, e: in.E, c: in.E.Config, sets: map[string]*Set{}, counters: map[string]bool{}, limitKeys: map[string]string{}, chains: map[string]*Chain{}, staticSvc: map[string]bool{},
		zoneIfs: map[string][]string{}, zoneNum: map[string]uint32{}, aliasRow: map[string]schema.Row{}, targets: map[string]bool{}, pairTimeouts: map[fw.Pair][]TimeoutObject{},
		out: &Output{PairMarks: map[string]uint32{}, Log: map[string]Meta{}, RowPairs: map[string][]string{}, Expansions: map[string]int{}, RowFamily: map[string]string{}, LimitRefused: map[string]string{}, Unresolved: map[string][]string{}, Implicit: map[string]int{}, PairRules: map[string]int{}, Timeouts: map[string]string{}, Helpers: map[string]string{}},
	}
	c.settings = fw.Singleton(c.c, fw.SetPath)
	get := func(n string) schema.Value { return fw.Get(&fw.Settings, c.settings, n) }
	c.logRate = get("log-rate").Str()
	c.connlog = get("connection-log").Bool()
	c.denied = get("connection-log-denied").Bool()
	c.manglelog = get("connection-log-mangle").Bool()
	c.sendBoth = get("connection-log-send").Str() == "both"
	for _, it := range get("connection-log-drop-noise").Items() {
		c.noise = append(c.noise, it.Str())
	}
	for _, r := range c.c.Rows(fw.AliasPath) {
		c.aliasRow[r.Get("name").Str()] = r
	}
	for _, r := range c.c.Rows(fw.RulePath) {
		for _, field := range []string{"add-src-to-alias", "add-dst-to-alias"} {
			if t := r.Get(field).Str(); t != "" && !c.off(fw.RulePath, r) {
				c.targets[t] = true
			}
		}
	}
	for _, r := range c.c.Rows(fw.ZonePath) {
		if c.off(fw.ZonePath, r) {
			continue
		}
		n := r.Get("name").Str()
		c.zones = append(c.zones, n)
		for _, it := range r.Get("interfaces").Items() {
			c.zoneIfs[n] = append(c.zoneIfs[n], it.Str())
		}
		id, ok := c.e.ID(schema.PoolZone, r.ID)
		if !ok {
			return nil, fmt.Errorf("zone %s has no number yet", n)
		}
		c.zoneNum[n] = id
	}
	c.zoneNum["self"] = fw.SelfZone
	c.addVMACs()
	c.out.ZoneNums = maps.Clone(c.zoneNum)
	c.out.ZoneIfs = maps.Clone(c.zoneIfs)
	for _, z := range c.zones {
		s := &Set{Name: "z_" + z, Type: "ifname"}
		for _, n := range c.zoneIfs[z] {
			s.Elements = append(s.Elements, strconv.Quote(n))
		}
		c.addSet(s)
	}
	c.out.Flowtable = in.Offload
	if len(c.out.Flowtable) > 0 {
		// Which interfaces each offloaded flow uses, so a zone change ends only the flows of the
		// interfaces that moved (A-2104). Each record holds its connection's count, so the kernel's set
		// garbage collection drops it when the connection is gone.
		c.addSet(&Set{Name: OffloadRecords4, Type: "typeof ct id . ct original ip saddr . meta iif . meta oif", Flags: "dynamic", Dyn: true, Size: OffloadRecordSize})
		c.addSet(&Set{Name: OffloadRecords6, Type: "typeof ct id . ct original ip6 saddr . meta iif . meta oif", Flags: "dynamic", Dyn: true, Size: OffloadRecordSize})
	}
	c.out.FTCounter = get("flow-offload-counter").Bool()
	c.out.FTPriority = int(get("flow-offload-priority").Int())
	if err := c.build(); err != nil {
		return nil, err
	}
	c.dropEmptyHooks()
	sort.Slice(c.out.Sets, func(i, j int) bool { return c.out.Sets[i].Name < c.out.Sets[j].Name })
	for n := range c.counters {
		c.out.Counters = append(c.out.Counters, n)
	}
	sort.Strings(c.out.Counters)
	return c.out, nil
}

func (c *compiler) addSet(s *Set) {
	if _, ok := c.sets[s.Name]; ok {
		return
	}
	c.sets[s.Name] = s
	c.out.Sets = append(c.out.Sets, *s)
}

func (c *compiler) chain(name, base string) *Chain {
	if ch, ok := c.chains[name]; ok {
		return ch
	}
	ch := &Chain{Name: name, Base: base}
	c.chains[name] = ch
	c.out.Chains = append(c.out.Chains, ch)
	return ch
}

// add appends a rule. The tag goes in its comment, so a read-back can follow rules in order.
func (ch *Chain) add(text, tag string) {
	if len(tag) > 120 {
		tag = tag[:120]
	}
	ch.Rules = append(ch.Rules, Rule{Text: strings.TrimSpace(text) + " comment " + strconv.Quote(tag), Tag: tag})
}

func (c *compiler) counter(name string) string {
	c.counters[name] = true
	return `counter name "` + name + `"`
}

// PairChain names a pair's chain. A dot can't be in a zone's name, so two pairs can't share one.
func PairChain(p fw.Pair) string { return "pair_" + p.From + "." + p.To }

// PairCounter names a counter on one of a pair's implicit rows.
func PairCounter(p fw.Pair, kind string) string {
	return "p_" + p.From + "." + p.To + "." + kind
}

// RowCounter names a row's counter.
func RowCounter(id string) string { return "c_" + id }

// LogSeen and LogLines name the two counters around a rate-limited log statement: what reached it,
// and what the limit let through to be logged. The difference is what the limit kept out of the log,
// which status shows, so a flood's suppressed lines are never silent (A-760).
func LogSeen(base string) string  { return base + ".log-seen" }
func LogLines(base string) string { return base + ".log-lines" }

// limitedLog is a log statement behind its rate limit, counted on both sides of the limit.
func (c *compiler) limitedLog(base, rate, stmt string) string {
	return fmt.Sprintf("%s limit rate %s %s %s", c.counter(LogSeen(base)), rateText(rate), c.counter(LogLines(base)), stmt)
}

func (c *compiler) build() error {
	raw := c.chain("raw_pre", "type filter hook prerouting priority raw;")
	rawOut := c.chain("raw_out", "type filter hook output priority raw;")
	manglePre := c.chain("mangle_pre", "type filter hook prerouting priority mangle;")
	natPre := c.chain("nat_pre", "type nat hook prerouting priority dstnat;")
	mangleIn := c.chain("mangle_in", "type filter hook input priority mangle;")
	input := c.chain("input", "type filter hook input priority filter; policy drop;")
	mangleFwd := c.chain("mangle_fwd", "type filter hook forward priority mangle;")
	forward := c.chain("forward", "type filter hook forward priority filter; policy drop;")
	mangleOut := c.chain("mangle_out", "type route hook output priority mangle;")
	output := c.chain("output", "type filter hook output priority filter; policy drop;")
	manglePost := c.chain("mangle_post", "type filter hook postrouting priority mangle;")
	natPost := c.chain("nat_post", "type nat hook postrouting priority srcnat;")
	_ = rawOut

	c.compileRPF(raw)
	if err := c.compileMangleRows(map[string]*Chain{"raw-prerouting": raw, "prerouting": manglePre, "input": mangleIn, "forward": mangleFwd, "output": mangleOut, "postrouting": manglePost}); err != nil {
		return err
	}
	c.compileTunnelClamps(mangleFwd, mangleOut)
	c.compileReturn(manglePre, mangleOut)
	c.compileRawStage(raw, rawOut)
	if err := c.compilePairs(raw); err != nil {
		return err
	}
	c.compileNAT(natPre, natPost)
	c.compileWANGuard()
	c.foldKeyed(natPre)
	c.compileStale(forward)
	c.compileVMACQuiet(output)
	c.compileAddons(output)
	c.compileHelperUsers(output)
	c.compileGate(forward)
	c.compileDispatch(forward, input, output)
	c.compileContainerSource()
	return nil
}

// WANGuardCounter names the counter of what the WAN guard dropped for leaving by another WAN with a
// source that belongs to this one.
func WANGuardCounter(iface string) string { return "wan_guard_" + iface }

// compileWANGuard is the egress guard behind the failover flush (A-1751): after NAT, a packet leaving
// by one WAN with a source that belongs to another, its addresses, routed or delegated prefixes, is
// dropped and counted. The flush should leave it nothing to count, so a count is a flow it missed or a
// translation missing on the backup, said in the interface's status rather than leaked to an ISP that
// drops it anyway. Only with two WANs or more, as the return path's pins are.
func (c *compiler) compileWANGuard() {
	if len(c.in.Return) < 2 {
		return
	}
	var ch *Chain
	for _, ret := range c.in.Return {
		var others []string
		for _, o := range c.in.Return {
			if o.Iface != ret.Iface {
				for _, n := range c.ifGroup(o.Iface) {
					others = append(others, strconv.Quote(n))
				}
			}
		}
		var v4, v6 []string
		for _, p := range outermost(ret.Owns) {
			if p.Addr().Is4() {
				v4 = append(v4, p.String())
			} else {
				v6 = append(v6, p.String())
			}
		}
		if len(others) == 0 || len(v4)+len(v6) == 0 {
			continue
		}
		if ch == nil {
			ch = c.chain("wan_guard", "type filter hook postrouting priority 101;")
		}
		counter := c.counter(WANGuardCounter(ret.Iface))
		for _, f := range []struct {
			word string
			set  []string
		}{{"ip", v4}, {"ip6", v6}} {
			if len(f.set) == 0 {
				continue
			}
			ch.add(fmt.Sprintf("oifname { %s } %s saddr { %s } %s drop", strings.Join(others, ", "), f.word, strings.Join(f.set, ", "), counter), "implicit:wan-guard:"+ret.Iface)
		}
	}
}

// outermost leaves out each prefix another covers, as an nft set refuses overlapping intervals, in
// order.
func outermost(ps []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for i, p := range ps {
		p = p.Masked()
		covered := false
		for j, q := range ps {
			q = q.Masked()
			if i != j && q.Bits() <= p.Bits() && q.Contains(p.Addr()) && (q != p || j < i) {
				covered = true
				break
			}
		}
		if !covered {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// compileStale is RFC 7084 L-14, first in forward: traffic from a prefix the ISP has taken back
// can't get an answer, so it's told so at once, with code 5, "source address failed
// ingress/egress policy", rather than leaving to fail. Between the box's own prefixes it still
// flows, as the hosts' old addresses still work on the LANs until they lapse.
func (c *compiler) compileStale(forward *Chain) {
	if len(c.in.Stale) == 0 {
		return
	}
	join := func(ps []netip.Prefix) string {
		var s []string
		for _, p := range ps {
			s = append(s, p.String())
		}
		return strings.Join(s, ", ")
	}
	line := fmt.Sprintf("ip6 saddr { %s } ", join(c.in.Stale))
	if len(c.in.Own) > 0 {
		line += fmt.Sprintf("ip6 daddr != { %s } ", join(c.in.Own))
	}
	forward.add(line+c.counter(StaleCounter)+" reject with icmpv6 type policy-fail", "implicit:stale-prefix")
}

// compileRPF is a zone's rpf: first in raw, so a forged source is gone before anything spends time on
// it. The unspecified source is let by, as DHCP and duplicate address detection send from it.
func (c *compiler) compileRPF(raw *Chain) {
	for _, r := range c.c.Rows(fw.ZonePath) {
		mode := fw.Get(&fw.Zone, r, "rpf").Str()
		if c.off(fw.ZonePath, r) || mode == "no" || mode == "" {
			continue
		}
		z := r.Get("name").Str()
		lookup := "fib saddr . iif oif missing"
		if mode == "loose" {
			lookup = "fib saddr oif missing"
		}
		counter := c.counter("p_rpf_" + z)
		// A virtual MAC's macvlan stands for its parent, and the route back to the hosts is the
		// parent's: the kernel's strict lookup by the incoming device would find none on the macvlan.
		// So strict skips the macvlans here, and checks each below against its parent (A-3174).
		in := "iifname @z_" + z
		var macvlans []string
		if mode == "strict" {
			macvlans = c.zoneVMACs(z)
			if len(macvlans) > 0 {
				q := make([]string, len(macvlans))
				for i, m := range macvlans {
					q[i] = strconv.Quote(m)
				}
				in += " iifname != { " + strings.Join(q, ", ") + " }"
			}
		}
		raw.add(fmt.Sprintf("%s meta nfproto ipv4 ip saddr != 0.0.0.0 %s %s drop", in, lookup, counter), "implicit:rpf:"+z)
		raw.add(fmt.Sprintf("%s meta nfproto ipv6 ip6 saddr != :: %s %s drop", in, lookup, counter), "implicit:rpf:"+z)
		parents := schemaha.VMACParents(c.vmacs)
		for _, m := range macvlans {
			// The best route back leaves by the parent or by the macvlan itself, or the packet is
			// dropped. A source with no route at all gives no name, and is dropped too.
			by := fmt.Sprintf("fib saddr oifname != { %s, %s }", strconv.Quote(parents[m]), strconv.Quote(m))
			raw.add(fmt.Sprintf("iifname %q meta nfproto ipv4 ip saddr != 0.0.0.0 %s %s drop", m, by, counter), "implicit:rpf:"+z)
			raw.add(fmt.Sprintf("iifname %q meta nfproto ipv6 ip6 saddr != :: %s %s drop", m, by, counter), "implicit:rpf:"+z)
		}
	}
}

// zoneVMACs is the virtual-MAC macvlans a zone holds, sorted.
func (c *compiler) zoneVMACs(z string) []string {
	parents := schemaha.VMACParents(c.vmacs)
	var out []string
	for _, n := range c.zoneIfs[z] {
		if _, ok := parents[n]; ok {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// compileRawStage is stage=raw: a drop ahead of connection tracking, in list order, after the mangle
// rows of raw-prerouting and ahead of any track= exception. The pair is found the way the stateless
// classifier finds it, by a route lookup, as nothing later has run yet. What the box sends is past
// routing in output, so its own interface names it.
func (c *compiler) compileRawStage(raw, rawOut *Chain) {
	for _, er := range c.e.Rows(fw.RulePath) {
		if !er.Enabled() {
			continue
		}
		r, ok := c.c.Row(fw.RulePath, er.ID)
		if !ok || fw.Get(&fw.Rule, r, "stage").Str() != "raw" {
			continue
		}
		exps, skip := c.expand(&fw.Rule, r, "drop", false)
		if skip != "" {
			c.out.Notes = append(c.out.Notes, "rule "+ruleName(r)+" isn't compiled: "+skip)
			continue
		}
		counter := ""
		if fw.Get(&fw.Rule, r, "counters").Bool() {
			counter = c.counter(RowCounter(r.ID)) + " "
		}
		tag := "rule:" + r.ID + ":raw"
		for _, p := range fw.RowPairs(c.c, r) {
			for _, e := range exps {
				// The line ahead of the row's matches, and the chain it goes in. A source or key the
				// rule's full set had no room for is counted and dropped on a line after it.
				ch, lead := raw, ""
				switch {
				case p.From == "self":
					ch, lead = rawOut, fmt.Sprintf("oifname @z_%s", p.To)
				case p.To == "self":
					lead = fmt.Sprintf("iifname @z_%s fib daddr type local", p.From)
				default:
					lead = fmt.Sprintf("iifname @z_%s fib daddr . mark oifname @z_%s", p.From, p.To)
				}
				// Its log and quota as an ordinary row has them (A-3950): the log by the row's
				// matches ahead of the drop, the quota ahead of the counter on the drop's line.
				if l := c.rawRowLog(c.pair(p), r); l != "" {
					ch.add(lead+" "+e.pre+" "+l, tag+":log")
				}
				ch.add(fmt.Sprintf("%s %s %s%sdrop", lead, e.text, c.rawQuota(r), counter), tag)
				for _, l := range c.limitLines(r, "drop", e.pre, e.text) {
					ch.add(lead+" "+l, tag+":limit-untracked")
				}
				c.out.Expansions[r.ID]++
			}
		}
		c.out.RowFamily[r.ID] = familyWord(exps)
	}
}

// verdictMap writes "iifname vmap { "a" : jump x, ... }" for zones with interfaces.
func (c *compiler) dispatchLine(field string, chainFor func(zone string) string, tag string, ch *Chain) {
	var items []string
	for _, z := range c.zones {
		for _, n := range c.zoneIfs[z] {
			items = append(items, fmt.Sprintf("%q : jump %s", n, chainFor(z)))
		}
	}
	if len(items) > 0 {
		ch.add(field+" vmap { "+strings.Join(items, ", ")+" }", tag)
	}
}

func (c *compiler) compileDispatch(forward, input, output *Chain) {
	unzoned := func(ch *Chain) {
		if fw.Get(&fw.Settings, c.settings, "log-unzoned-deny").Bool() {
			ch.add(c.limitedLog("p_unzoned_"+ch.Name, c.logRate, c.logStmt("fw:unzoned:deny ")), "implicit:unzoned-log")
		}
		ch.add(c.counter("p_unzoned_"+ch.Name)+" drop", "implicit:unzoned-deny")
	}
	input.add(`iifname "lo" accept`, "implicit:loopback")
	c.chain(ToolChain, "")
	input.add("jump "+ToolChain, "implicit:tool")
	output.add(`oifname "lo" accept`, "implicit:loopback")
	c.compileSyncRows(input, output)
	c.dispatchLine("iifname", func(z string) string { return "from_" + z }, "implicit:dispatch", forward)
	unzoned(forward)
	c.dispatchLine("iifname", func(z string) string { return PairChain(fw.Pair{From: z, To: "self"}) }, "implicit:dispatch", input)
	unzoned(input)
	c.dispatchLine("oifname", func(z string) string { return PairChain(fw.Pair{From: "self", To: z}) }, "implicit:dispatch", output)
	unzoned(output)
	for _, from := range c.zones {
		ch := c.chain("from_"+from, "")
		c.dispatchLine("oifname", func(z string) string { return PairChain(fw.Pair{From: from, To: z}) }, "implicit:dispatch", ch)
		unzoned(ch)
	}
}

// logStmt is a plain log statement, by the settings' target.
func (c *compiler) logStmt(prefix string) string {
	get := func(n string) schema.Value { return fw.Get(&fw.Settings, c.settings, n) }
	if get("log-target").Str() == "kernel" {
		return "log prefix " + strconv.Quote(prefix)
	}
	s := fmt.Sprintf("log group %d", get("log-group").Int())
	if n := get("log-snaplen").Int(); n > 0 {
		s += fmt.Sprintf(" snaplen %d", n)
	}
	if n := get("log-queue-threshold").Int(); n > 0 {
		s += fmt.Sprintf(" queue-threshold %d", n)
	}
	return s + " prefix " + strconv.Quote(prefix)
}

// ruleLogStmt is a rule's own log, with its level and flags, which only the kernel's log has.
func (c *compiler) ruleLogStmt(r schema.Row, prefix string) string {
	if fw.Get(&fw.Settings, c.settings, "log-target").Str() != "kernel" {
		return c.logStmt(prefix)
	}
	s := "log"
	if lvl := fw.Get(&fw.Rule, r, "log-level").Str(); lvl != "" && lvl != "warn" {
		s += " level " + lvl
	}
	var tcp, other []string
	for _, it := range r.Get("log-flags").Items() {
		switch it.Str() {
		case "tcp-sequence":
			tcp = append(tcp, "sequence")
		case "tcp-options":
			tcp = append(tcp, "options")
		case "ip-options":
			other = append(other, "ip options")
		default:
			other = append(other, it.Str())
		}
	}
	if len(tcp) > 0 {
		s += " flags tcp " + strings.Join(tcp, ",")
	}
	for _, o := range other {
		s += " flags " + o
	}
	return s + " prefix " + strconv.Quote(prefix)
}

func rateText(r string) string {
	a, b, ok := strings.Cut(r, ":")
	if ok {
		return a + " burst " + b + " packets"
	}
	return a
}

func zonesMask(from, to uint32) uint32 { return from<<fw.CTFromShift | to<<fw.CTToShift }

func hex32(v uint32) string { return fmt.Sprintf("0x%08x", v) }

func (c *compiler) pairMark(p fw.Pair) uint32 { return zonesMask(c.zoneNum[p.From], c.zoneNum[p.To]) }

// pairInfo is a pair with its row, if it has one.
type pairInfo struct {
	p        fw.Pair
	row      schema.Row
	explicit bool
	hasRows  bool
	get      func(string) schema.Value
}

func (c *compiler) pair(p fw.Pair) pairInfo {
	r, ok := fw.PolicyRow(c.c, p)
	if !ok {
		r = schema.NewRow("", "")
	}
	return pairInfo{p: p, row: r, explicit: ok, hasRows: len(c.pairRules[p]) > 0 || len(c.pairCompanions[p]) > 0, get: func(n string) schema.Value { return fw.Get(&fw.Policy, r, n) }}
}

// accepts says whether a pair can carry connections at all: a row, or self to a zone's default.
func (pi pairInfo) carries() bool {
	return pi.explicit || pi.p.From == "self" || pi.p.To == "self" || pi.hasRows
}

func (pi pairInfo) defaultAction() string {
	if !pi.explicit {
		if pi.p.From == "self" {
			return "accept"
		}
		return "drop"
	}
	return pi.get("default-action").Str()
}

func (pi pairInfo) stateless() bool { return pi.explicit && pi.get("tracking").Str() == "stateless" }

func (c *compiler) allPairs() []fw.Pair {
	var out []fw.Pair
	for _, a := range c.zones {
		for _, b := range c.zones {
			out = append(out, fw.Pair{From: a, To: b})
		}
		out = append(out, fw.Pair{From: a, To: "self"}, fw.Pair{From: "self", To: a})
	}
	return out
}

// mirror is a row with source and destination swapped, for both-directions.
func mirror(r schema.Row) schema.Row {
	out := r
	for _, s := range [][2]string{{"src-address", "dst-address"}, {"src-alias", "dst-alias"}, {"src-port", "dst-port"}, {"src-service", "dst-service"}, {"in-interface", "out-interface"}} {
		a, b := r.Get(s[0]), r.Get(s[1])
		out = out.With(s[0], b).With(s[1], a)
	}
	return out
}

type placed struct {
	row    schema.Row
	mirror bool
}

// rulesByPair puts the global list into pairs, in list order (A-06).
func (c *compiler) rulesByPair() map[fw.Pair][]placed {
	out := map[fw.Pair][]placed{}
	for _, er := range c.e.Rows(fw.RulePath) {
		if !er.Enabled() {
			continue
		}
		r, ok := c.c.Row(fw.RulePath, er.ID)
		if !ok {
			continue
		}
		pairs := fw.RowPairs(c.c, r)
		if fw.Get(&fw.Rule, r, "stage").Str() == "raw" {
			// It drops at raw priority, ahead of every pair, so no pair chain holds it.
			for _, p := range pairs {
				c.out.RowPairs[r.ID] = append(c.out.RowPairs[r.ID], p.String())
			}
			continue
		}
		for _, p := range pairs {
			out[p] = append(out[p], placed{row: r})
			c.out.RowPairs[r.ID] = append(c.out.RowPairs[r.ID], p.String())
			if fw.Get(&fw.Rule, r, "both-directions").Bool() {
				rev := p.Reverse()
				out[rev] = append(out[rev], placed{row: mirror(r), mirror: true})
				c.out.RowPairs[r.ID] = append(c.out.RowPairs[r.ID], rev.String())
			}
		}
	}
	return out
}

func (c *compiler) implicit(p fw.Pair, ch *Chain, text, kind string) {
	if tos := c.pairTimeouts[p]; len(tos) > 0 && acceptsNew(kind) && strings.HasSuffix(text, " accept") {
		// Each line has its family's, and a line of both is split if a policy is of one.
		fam := lineFamily(text)
		body := strings.TrimSuffix(text, " accept")
		if fam == 0 && needsFamilyLines(tos) {
			for _, f := range []int{4, 6} {
				ch.add(familyGuard(body, f)+" "+timeoutStmts(tos, f)+"accept", "implicit:"+kind)
				c.out.Implicit[p.String()]++
			}
			return
		}
		text = body + " " + timeoutStmts(tos, fam) + "accept"
	}
	ch.add(text, "implicit:"+kind)
	c.out.Implicit[p.String()]++
}

// offloadRecord writes what records a flow's interfaces just above its flow add line, on a line of its
// own for each family so a full set stops only the record and never the offload (A-2104). The record
// is the packet's in and out interfaces: a flow is offloaded on its first established packet, so its
// record names both its interfaces (measured, spike 14).
func (c *compiler) offloadRecord(p fw.Pair, ch *Chain, match string) {
	c.implicit(p, ch, match+" meta nfproto ipv4 add @"+OffloadRecords4+" { ct id . ct original ip saddr . meta iif . meta oif ct count over 0 }", "offload")
	c.implicit(p, ch, match+" meta nfproto ipv6 add @"+OffloadRecords6+" { ct id . ct original ip6 saddr . meta iif . meta oif ct count over 0 }", "offload")
}

// acceptsNew says an implicit row of this kind accepts what starts a connection, so a pair's timeout
// policies go on it.
func acceptsNew(kind string) bool {
	for _, k := range []string{"default", "management:", "tunnel-listen:", "addon-listen:", "check-probe:", "dnat-companion:", "acme-http-01:"} {
		if kind == k || strings.HasSuffix(k, ":") && strings.HasPrefix(kind, k) {
			return true
		}
	}
	return false
}

// lineFamily is the family a line's text fixes, or 0.
func lineFamily(t string) int {
	for _, fam := range []int{4, 6} {
		if strings.Contains(t, fmt.Sprintf("meta nfproto ipv%d", fam)) || familyGuard(t, fam) == t {
			return fam
		}
	}
	return 0
}

// countedVerdict is a named counter on an implicit row, then what it does.
func (c *compiler) ctr(p fw.Pair, kind string) string { return c.counter(PairCounter(p, kind)) }

func (c *compiler) compilePairs(raw *Chain) error {
	rules := c.rulesByPair()
	companions := c.companions()
	c.pairRules, c.pairCompanions = rules, companions
	// Raw comes first in order: mangle rows there run ahead of the classifier.
	for _, p := range c.allPairs() {
		c.out.PairMarks[PairChain(p)] = c.pairMark(p)
		if err := c.compilePair(p, rules[p], companions[p], raw); err != nil {
			return err
		}
	}
	// Stateless classifier rows follow every track= exception (see compilePair).
	for _, p := range c.allPairs() {
		pi := c.pair(p)
		if pi.stateless() && p.From != "self" && p.To != "self" {
			raw.add(fmt.Sprintf("iifname @z_%s fib daddr . mark oifname @z_%s notrack", p.From, p.To), "implicit:stateless:"+p.String())
		}
	}
	return nil
}

func (c *compiler) compilePair(p fw.Pair, rows []placed, companions []schema.Row, raw *Chain) error {
	ch := c.chain(PairChain(p), "")
	pi := c.pair(p)
	rev := c.pair(p.Reverse())
	// The pair's timeout policies go on each line of it that accepts a new connection, after a rule's
	// own, as the first one set on a connection is what it keeps, measured (A-171).
	if pi.explicit && !pi.stateless() {
		c.pairTimeouts[p] = c.timeouts(pi.get("ct-timeout-policy").Items())
	}
	ch.add(c.ctr(p, "in"), "implicit:pair")
	c.out.Implicit[p.String()]++
	if pi.stateless() {
		c.statelessPair(pi, rows, ch, raw)
		return nil
	}
	mark := c.pairMark(p)
	established := func() {
		var parts []string
		// What started in this pair, and replies to what started in the reverse.
		if pi.carries() && (!pi.explicit || pi.get("implicit-established").Bool()) {
			parts = append(parts, c.establishedRule(pi, "original", mark))
		}
		if rev.carries() && !rev.stateless() && (!rev.explicit || rev.get("implicit-established").Bool()) {
			parts = append(parts, c.establishedRule(rev, "reply", c.pairMark(rev.p)))
		}
		for _, text := range parts {
			c.implicit(p, ch, text+" "+c.ctr(p, "established")+" accept", "established")
		}
	}
	// Neighbour discovery has no connection, so it has to come before anything looking at one: the
	// kernel calls it invalid.
	if (p.To == "self" || p.From == "self") && fw.Get(&fw.Settings, c.settings, "implicit-nd").Bool() {
		types := "nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert"
		if p.To == "self" {
			c.implicit(p, ch, "icmpv6 type { "+types+" } ip6 hoplimit 255 "+c.ctr(p, "nd")+" accept", "nd")
			c.implicit(p, ch, "ip6 saddr fe80::/10 icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } "+c.ctr(p, "mld")+" accept", "mld")
		} else {
			c.implicit(p, ch, "icmpv6 type { "+types+" } "+c.ctr(p, "nd")+" accept", "nd")
			c.implicit(p, ch, "icmpv6 type { mld-listener-query, mld-listener-report, mld-listener-done, mld2-listener-report } "+c.ctr(p, "mld")+" accept", "mld")
		}
	}
	// The box's own DHCP clients: a DHCPv6 solicit goes to a multicast group and its answer comes from
	// the server's link-local address, which conntrack can't pair, and a DHCPv4 renewal has to leave.
	// Only on interfaces a client runs on, in the zone the pair is about.
	if p.To == "self" || p.From == "self" {
		zone := p.From
		if p.From == "self" {
			zone = p.To
		}
		v4, v6 := c.dhcpClientIfs(zone)
		dir, sp4, dp4, sp6, dp6 := "iifname", 67, 68, 547, 546
		if p.From == "self" {
			dir, sp4, dp4, sp6, dp6 = "oifname", 68, 67, 546, 547
		}
		if len(v4) > 0 {
			c.implicit(p, ch, fmt.Sprintf("%s { %s } meta nfproto ipv4 udp sport %d udp dport %d %s accept", dir, quoted(v4), sp4, dp4, c.ctr(p, "dhcp-client")), "dhcp-client")
		}
		if len(v6) > 0 {
			ll := "ip6 saddr fe80::/10"
			if p.From == "self" {
				ll = "ip6 daddr { ff02::1:2, fe80::/10 }"
			}
			c.implicit(p, ch, fmt.Sprintf("%s { %s } %s udp sport %d udp dport %d %s accept", dir, quoted(v6), ll, sp6, dp6, c.ctr(p, "dhcp-client")), "dhcp-client")
		}
	}
	// Offload is only for what the established row passes: a flow in the flowtable skips everything
	// after this, so with that row off, the rows that could deny it would never see it again. A rule
	// with offload=no marked its connections, and they stay on the normal path.
	noOffload := fmt.Sprintf(" ct mark & %s == 0x00000000", hex32(fw.CTNoOffload))
	// An L2TP session's flows stay on the normal path: offloaded, the kernel's software flowtable
	// sent them on a path that lost most of their packets (IPv6 not at all) and took them past the
	// session's shaper (measured, scaling round 2 part C). PPPoE's and WireGuard's offload as they
	// should, through their own interfaces.
	if l2 := c.l2tpSessions(); len(l2) > 0 {
		noOffload += fmt.Sprintf(" iifname != { %s } oifname != { %s }", quoted(l2), quoted(l2))
	}
	if pi.explicit && pi.get("offload").Bool() && pi.get("implicit-established").Bool() && len(c.out.Flowtable) > 0 {
		pin := ""
		if pi.get("established-pin").Bool() {
			pin = fmt.Sprintf(" ct mark & %s == %s", hex32(fw.CTZonesMask), hex32(mark))
		}
		c.offloadRecord(p, ch, "meta l4proto { tcp, udp } ct state established"+pin+noOffload)
		c.implicit(p, ch, "meta l4proto { tcp, udp } ct state established"+pin+noOffload+" flow add @ft", "offload")
	}
	if rev.explicit && rev.get("offload").Bool() && rev.get("implicit-established").Bool() && len(c.out.Flowtable) > 0 && !rev.stateless() {
		// A flow is added on whichever direction's packet comes first.
		pin := ""
		if rev.get("established-pin").Bool() {
			pin = fmt.Sprintf(" ct mark & %s == %s", hex32(fw.CTZonesMask), hex32(c.pairMark(rev.p)))
		}
		c.offloadRecord(p, ch, "meta l4proto { tcp, udp } ct state established ct direction reply"+pin+noOffload)
		c.implicit(p, ch, "meta l4proto { tcp, udp } ct state established ct direction reply"+pin+noOffload+" flow add @ft", "offload")
	}
	established()
	c.helperRows(p, ch)
	if !pi.carries() {
		// No row. Nothing starts here, and only replies get this far, which is all above.
		c.defaultRow(pi, ch)
		return nil
	}
	// What a reject of untracked traffic sends belongs to no connection, so conntrack calls it invalid, or
	// it's untracked. It has to get out, so it goes ahead of what drops those. Only the box's own, and
	// only what a reject sends.
	if p.From == "self" {
		c.implicit(p, ch, "ct state { invalid, untracked } meta l4proto tcp tcp flags & rst == rst "+c.ctr(p, "reject-reply")+" accept", "reject-reply")
		c.implicit(p, ch, "ct state { invalid, untracked } icmp type destination-unreachable "+c.ctr(p, "reject-reply")+" accept", "reject-reply")
		c.implicit(p, ch, "ct state { invalid, untracked } icmpv6 type destination-unreachable "+c.ctr(p, "reject-reply")+" accept", "reject-reply")
	}
	if !pi.explicit || pi.get("implicit-invalid-drop").Bool() {
		if pi.explicit && pi.get("log-invalid").Bool() {
			prefix := "fw:" + p.String() + ":invalid-drop "
			c.implicit(p, ch, "ct state invalid "+c.limitedLog(PairCounter(p, "invalid"), c.logRate, c.logStmt(prefix)), "invalid-log")
		}
		c.implicit(p, ch, "ct state invalid "+c.ctr(p, "invalid")+" drop", "invalid-drop")
	}
	c.implicit(p, ch, fmt.Sprintf("ct state new ct mark set ct mark & %s | %s", hex32(^fw.CTZonesMask), hex32(mark)), "record-zones")
	// A track=no rule accepts here, ahead of what drops anything untracked, with the rows above it.
	c.trackRows(pi, rows, raw, ch, "no", "notrack", "ct state untracked")
	prefix := "fw:" + p.String() + ":untracked-drop "
	c.implicit(p, ch, "ct state untracked "+c.limitedLog(PairCounter(p, "untracked"), c.logRate, c.logStmt(prefix)), "untracked-log")
	c.implicit(p, ch, "ct state untracked "+c.ctr(p, "untracked")+" drop", "untracked-drop")
	c.connRateRows(pi, ch)
	c.connLimitRows(pi, ch)
	if !pi.explicit || pi.get("implicit-icmp-errors").Bool() {
		c.icmpErrors(pi, ch)
	}
	c.compileImplicitAccepts(pi, ch)
	for _, n := range companions {
		c.companionRow(p, n, ch)
	}
	// track=yes in a pair that tracks anyway is an ordinary row, as a to=any rule can land in both.
	for _, pl := range rows {
		if fw.Get(&fw.Rule, pl.row, "track").Str() != "no" {
			c.compileRule(pi, pl, ch)
		}
	}
	c.out.PairRules[p.String()] += len(rows)
	c.foldKeyed(ch)
	c.foldRuleMaps(ch)
	c.addonListens(pi, ch, false)
	c.defaultRow(pi, ch)
	return nil
}

func (c *compiler) establishedRule(pi pairInfo, dir string, mark uint32) string {
	s := "ct direction " + dir + " ct state established,related"
	if !pi.explicit || pi.get("established-pin").Bool() {
		s += fmt.Sprintf(" ct mark & %s == %s", hex32(fw.CTZonesMask), hex32(mark))
	}
	return s
}

// icmpErrors passes an error belonging to a connection, in a stateful pair. The kernel only calls
// one related if it belongs to a connection, so nothing else gets through this, and the pin says
// it's this pair's. Spike 10: without it, path MTU discovery fails silently.
func (c *compiler) icmpErrors(pi pairInfo, ch *Chain) {
	p := pi.p
	pin := ""
	if !pi.explicit || pi.get("established-pin").Bool() {
		pin = fmt.Sprintf(" ct mark & %s == %s", hex32(fw.CTZonesMask), hex32(c.pairMark(p)))
	}
	c.implicit(p, ch, "ct state related"+pin+" icmp type { destination-unreachable, time-exceeded, parameter-problem } "+c.ctr(p, "icmp-errors")+" accept", "icmp-errors")
	c.implicit(p, ch, "ct state related"+pin+" icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } "+c.ctr(p, "icmp-errors")+" accept", "icmp-errors")
}

func (c *compiler) statelessPair(pi pairInfo, rows []placed, ch *Chain, raw *Chain) {
	p := pi.p
	c.trackRows(pi, rows, raw, ch, "yes", "accept", "ct state new,established,related")
	prefix := "fw:" + p.String() + ":stateless-miss "
	c.implicit(p, ch, "ct state != untracked "+c.limitedLog(PairCounter(p, "stateless-miss"), c.logRate, c.logStmt(prefix)), "stateless-miss-log")
	c.implicit(p, ch, "ct state != untracked "+c.ctr(p, "stateless-miss")+" drop", "stateless-miss")
	if pi.get("implicit-icmp-errors").Bool() {
		c.implicit(p, ch, "icmp type { destination-unreachable, time-exceeded, parameter-problem } "+c.ctr(p, "icmp-errors")+" accept", "icmp-errors")
		c.implicit(p, ch, "icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } "+c.ctr(p, "icmp-errors")+" accept", "icmp-errors")
	}
	// And track=no in a pair that doesn't track is one too.
	for _, pl := range rows {
		if fw.Get(&fw.Rule, pl.row, "track").Str() != "yes" {
			c.compileRule(pi, pl, ch)
		}
	}
	c.out.PairRules[p.String()] += len(rows)
	c.foldRuleMaps(ch)
	c.addonListens(pi, ch, true)
	c.defaultRow(pi, ch)
}

// trackRows writes a pair's track= rows, with every row above the last of them, in the list's order.
// Whether to track has to be decided at raw priority, and so ahead of the pair's rows, but that's all
// that has to be early: what happens to the flow is still decided by the first row that matches it.
// So what's listed above a track= row applies to its traffic first, as what the list shows is what runs.
func (c *compiler) trackRows(pi pairInfo, rows []placed, raw, ch *Chain, word, rawVerdict, state string) {
	last := -1
	for i, pl := range rows {
		if fw.Get(&fw.Rule, pl.row, "track").Str() == word {
			last = i
		}
	}
	for i := 0; i <= last; i++ {
		pl := rows[i]
		if fw.Get(&fw.Rule, pl.row, "track").Str() == word {
			c.trackException(pi, pl, raw, rawVerdict, ch, state)
			continue
		}
		c.aheadOfTrack(pi, pl, rows[i+1:last+1], word, ch, state)
	}
}

// aheadOfTrack is an ordinary row above a track= row, for traffic in that state. An accept can only
// take what one of those rows would have taken, as that's the traffic it's first for, and anything else
// in that state is what the pair's own drop is there to catch: a classifier that named another pair.
func (c *compiler) aheadOfTrack(pi pairInfo, pl placed, below []placed, word string, ch *Chain, state string) {
	r := pl.row
	if word == "no" && len(fw.StatefulMatches(r.Get)) > 0 {
		return // It can't match what has no connection, and W-FW-47 says so
	}
	action := fw.Get(&fw.Rule, r, "action").Str()
	exps, skip := c.expand(&fw.Rule, r, action, false)
	if skip != "" {
		return // compileRule says why
	}
	tag := "rule:" + r.ID + ":ahead-of-track"
	counter := ""
	if fw.Get(&fw.Rule, r, "counters").Bool() {
		counter = c.counter(RowCounter(r.ID)) + " "
	}
	if action == "accept" {
		// A chain of its own, as this row's matches and those rows' may not be sayable on one line.
		sub := c.chain("tk_"+r.ID+"_"+pi.p.From+"."+pi.p.To, "")
		for _, b := range below {
			if fw.Get(&fw.Rule, b.row, "track").Str() != word {
				continue
			}
			inner, why := c.expand(&fw.Rule, b.row, "accept", false)
			if why != "" {
				continue
			}
			for _, n := range inner {
				// The row's gates ran once, at raw, to decide tracking; the packet is in this state because it
				// passed them, so they are not asked again.
				sub.add(n.pre+" "+counter+"accept", tag)
			}
		}
		for _, e := range exps {
			at, e := c.aheadSplit(r, action, ch, state, tag, e)
			at.add(e.lead+e.text+" jump "+sub.Name, tag)
			for _, l := range c.limitLines(r, action, e.pre, e.text) {
				at.add(e.lead+l, tag+":limit-untracked")
			}
		}
		return
	}
	v := action
	if action == "reject" {
		v = rejectStmt(fw.Get(&fw.Rule, r, "reject-with").Str())
	}
	for _, e := range exps {
		if fw.Get(&fw.Rule, r, "log").Bool() {
			prefix := r.Get("log-prefix").Str()
			if prefix == "" {
				prefix = "fw:" + pi.p.String() + ":" + ruleName(r) + " "
			}
			rate := fw.Get(&fw.Rule, r, "log-rate").Str()
			if rate == "" {
				rate = c.logRate
			}
			ch.add(state+" "+e.pre+" "+c.pairLog(pi, RowCounter(r.ID), "lbr_"+r.ID+"_"+pi.p.From+"."+pi.p.To, rate, c.ruleLogStmt(r, prefix), tag+":log-budget"), tag+":log")
		}
		if a := r.Get("add-src-to-alias").Str(); a != "" {
			c.addToAlias(ch, state+" "+e.pre, a, "saddr", fw.Get(&fw.Rule, r, "alias-timeout"), e.fam, tag+":add")
		}
		if a := r.Get("add-dst-to-alias").Str(); a != "" {
			c.addToAlias(ch, state+" "+e.pre, a, "daddr", fw.Get(&fw.Rule, r, "alias-timeout"), e.fam, tag+":add")
		}
		at, se := c.aheadSplit(r, action, ch, state, tag, e)
		at.add(se.lead+se.text+" "+counter+v, tag)
		for _, l := range c.limitLines(r, action, se.pre, se.text) {
			at.add(se.lead+l, tag+":limit-untracked")
		}
	}
}

// aheadLine is an expansion of a row written ahead of a track= row: lead (the state, or nothing in the
// row's own count chain) goes before each line.
type aheadLine struct {
	expansion
	lead string
}

// aheadSplit gives a row ahead of a track= row the split compileRule gives the row's own line:
// with both a count and a rate, the count is said once, on a line in ch that jumps to a chain of the
// row's own, with the count's full-set line beside it, and the rest is written in that chain, so the
// rate's full-set line no longer says the count again (A-4064). Without both, it is ch and the
// expansion as they were.
func (c *compiler) aheadSplit(r schema.Row, action string, ch *Chain, state, tag string, e expansion) (*Chain, aheadLine) {
	head, count, tail, both := splitCountRate(e)
	if !both {
		return ch, aheadLine{expansion: e, lead: state + " "}
	}
	h := fnv.New32a()
	fmt.Fprintf(h, "%s|%s|%s|%s", ch.Name, tag, state, e.text)
	sub := c.chain(fmt.Sprintf("rc_%s_%08x", r.ID, h.Sum32()), "")
	ch.add(state+" "+head+" jump "+sub.Name, tag)
	for _, l := range c.limitLines(r, action, e.pre, count) {
		ch.add(state+" "+l, tag+":limit-untracked")
	}
	return sub, aheadLine{expansion: expansion{fam: e.fam, text: tail}}
}

// rawRowLog is a track= or stage=raw row's log statement with its rate budget, as compileRule's
// logLine writes it, or nothing when the row doesn't log.
func (c *compiler) rawRowLog(pi pairInfo, r schema.Row) string {
	if !fw.Get(&fw.Rule, r, "log").Bool() {
		return ""
	}
	prefix := r.Get("log-prefix").Str()
	if prefix == "" {
		prefix = "fw:" + pi.p.String() + ":" + ruleName(r) + " "
	}
	rate := fw.Get(&fw.Rule, r, "log-rate").Str()
	if rate == "" {
		rate = c.logRate
	}
	return c.pairLog(pi, RowCounter(r.ID), "lbr_"+r.ID+"_"+pi.p.From+"."+pi.p.To, rate, c.ruleLogStmt(r, prefix), "rule:"+r.ID+":log-budget")
}

// rawQuota is a track= or stage=raw row's quota statement, with a space after it, or nothing.
func (c *compiler) rawQuota(r schema.Row) string {
	if q := fw.Get(&fw.Rule, r, "quota"); !q.IsZero() {
		return c.quota(r.ID, q.Int()) + " "
	}
	return ""
}

// trackException is the same flow in two places: a raw rule deciding tracking, and the pair's own.
func (c *compiler) trackException(pi pairInfo, pl placed, raw *Chain, rawVerdict string, ch *Chain, state string) {
	p := pi.p
	exps, skip := c.expand(&fw.Rule, pl.row, "accept", false)
	if skip != "" {
		c.out.Notes = append(c.out.Notes, "rule "+pl.row.ID+" isn't compiled: "+skip)
		return
	}
	for _, e := range exps {
		tag := "rule:" + pl.row.ID
		lead := fmt.Sprintf("iifname @z_%s fib daddr . mark oifname @z_%s", p.From, p.To)
		// The row's log and quota are the raw line's, which is what decides it (A-3950): the log
		// ahead of it, by the row's matches without its gates as an ordinary row logs, and the quota a gate
		// of its own, so a packet past it is tracked and goes to the rows below, as one over a rate does.
		if l := c.rawRowLog(pi, pl.row); l != "" {
			raw.add(lead+" "+e.pre+" "+l, tag+":log")
		}
		raw.add(fmt.Sprintf("%s %s %s%s", lead, e.text, c.rawQuota(pl.row), rawVerdict), tag+":track")
		// A source or key the row's full set had no room for matches no line above, so it is counted
		// here, and refused if the row says so.
		for _, l := range c.limitLines(pl.row, "accept", e.pre, e.text) {
			raw.add(lead+" "+l, tag+":limit-untracked")
		}
		stmt := ""
		if fw.Get(&fw.Rule, pl.row, "counters").Bool() {
			stmt = c.counter(RowCounter(pl.row.ID)) + " "
		}
		// The gates (limit, nth, random, dst-limit) are in the raw line only: they decide whether the
		// packet is tracked, and the state says it passed them. Asked again here, a packet that passed
		// the first and failed the second was dropped by the pair's untracked or stateless-miss drop.
		ch.add(state+" "+e.pre+" "+stmt+"accept", tag)
	}
	c.out.Expansions[pl.row.ID] += 2 * len(exps)
	c.out.RowFamily[pl.row.ID] = familyWord(exps)
}

// compileImplicitAccepts holds management, listeners and health checks.
func (c *compiler) compileImplicitAccepts(pi pairInfo, ch *Chain) {
	p := pi.p
	if p.To == "self" {
		c.management(p, ch)
		c.tunnelListeners(p, ch)
		c.routingProtocols(p, ch)
		c.acmeChallenges(p, ch)
	}
	if p.From == "self" {
		c.checkProbes(p, ch)
		c.containerProbes(p, ch)
	}
	if p.To == "self" || p.From == "self" {
		c.dhcpRows(p, ch)
		c.vrrpRows(p, ch)
	}
}

// Management ports. ssh's follow /system/service/ssh port (mgmtMatch), web's and api's follow
// theirs and their state (A-1530).
var mgmtPorts = map[string]string{"ssh": "tcp dport 22", "snmp": "udp dport 161"}

// mgmtMatch is a management service's match: ssh on /system/service/ssh port, 22 by default; web and
// api on their ports, and none while they are off.
func (c *compiler) mgmtMatch(name string) string {
	if name == "web" || name == "api" {
		ports := fw.WebPorts(c.c, name)
		switch len(ports) {
		case 0:
			return ""
		case 1:
			return "tcp dport " + strconv.Itoa(ports[0])
		}
		strs := make([]string, len(ports))
		for i, p := range ports {
			strs[i] = strconv.Itoa(p)
		}
		return "tcp dport { " + strings.Join(strs, ", ") + " }"
	}
	if name == "ssh" {
		if r, ok := c.c.Row("/system/service/ssh", schema.SingletonID); ok {
			if items := r.Get("port").Items(); len(items) > 0 {
				ports := make([]string, len(items))
				for i, it := range items {
					ports[i] = strconv.FormatInt(it.Int(), 10)
				}
				if len(ports) == 1 {
					return "tcp dport " + ports[0]
				}
				return "tcp dport { " + strings.Join(ports, ", ") + " }"
			}
		}
	}
	return mgmtPorts[name]
}

// mgmtMatches is a management service's matches. snmp's are on snmpd's listen ports, from the
// enabled users' sources, one line for each family, as snmpd can't limit a v3 user's source
// itself: with no user allowing a family, that family gets no line, and none is let in.
func (c *compiler) mgmtMatches(name string) []string {
	if name != "snmp" {
		if m := c.mgmtMatch(name); m != "" {
			return []string{m}
		}
		return nil
	}
	a := services.SNMPAccessOf(c.c)
	port := "udp dport " + services.PortList(a.Ports)
	var out []string
	for _, f := range []struct {
		word string
		ps   []netip.Prefix
	}{{"ip", a.V4}, {"ip6", a.V6}} {
		if len(f.ps) == 0 {
			continue
		}
		var list []string
		anySrc := false
		for _, p := range f.ps {
			anySrc = anySrc || p.Bits() == 0
			list = append(list, p.String())
		}
		if anySrc {
			out = append(out, "meta nfproto "+map[string]string{"ip": "ipv4", "ip6": "ipv6"}[f.word]+" "+port)
			continue
		}
		slices.Sort(list)
		list = mergeOverlapping(slices.Compact(list))
		out = append(out, f.word+" saddr { "+strings.Join(list, ", ")+" } "+port)
	}
	return out
}

func (c *compiler) management(p fw.Pair, ch *Chain) {
	for _, r := range c.c.Rows(fw.ZonePath) {
		if c.off(fw.ZonePath, r) || r.Get("name").Str() != p.From {
			continue
		}
		items := fw.ZoneManagement(r)
		if len(items) == 0 {
			return
		}
		srcs := []string{""}
		if a := r.Get("management-src-alias").Str(); a != "" {
			if !c.aliasReady(a, "accept") {
				c.out.Notes = append(c.out.Notes, "management on "+p.From+" waits for alias "+a)
				return
			}
			c.ensureAlias(a)
			srcs = []string{"ip saddr @l_" + a + "_v4", "ip6 saddr @l_" + a + "_v6"}
		}
		for _, m := range items {
			// A service's own allowed-from narrows it further, beside the zone's source alias.
			from := []string{""}
			if m == "ssh" || m == "web" || m == "api" {
				from = c.serviceFrom(m)
			}
			for _, zs := range srcs {
				for _, f := range from {
					if !sameFamily(zs, f) {
						continue
					}
					s := strings.TrimSpace(zs + " " + f)
					for _, match := range c.mgmtMatches(m) {
						if !sameFamily(s, match) {
							continue
						}
						key := "i:management:" + p.String()
						c.out.Log[key] = Meta{Kind: "implicit", Name: "management", From: p.From, To: p.To, Verdict: "accepted"}
						log := ""
						if c.connlog {
							log = fmt.Sprintf("log group %d prefix %q ", LogGroup, key)
							ch.add(FirstPacket+" "+s+" "+match+" "+log, "implicit:management-log")
						}
						c.implicit(p, ch, s+" "+match+" "+c.ctr(p, "management")+" accept", "management:"+m)
					}
				}
			}
		}
	}
}

// acmeChallenges is port 80 to the box for an ACME http-01 challenge open now, from the zones its
// certificate names, and only while it's open (A-312). The challenges come from the dynamic layer,
// which /system/certificate/challenge shows, so the row is there exactly as long as the challenge.
func (c *compiler) acmeChallenges(p fw.Pair, ch *Chain) {
	for _, r := range c.e.Rows("/system/certificate/challenge") {
		if r.Get("type").Str() != "http-01" || !slices.ContainsFunc(r.Get("zones").Items(), func(v schema.Value) bool { return v.Str() == p.From }) {
			continue
		}
		c.implicit(p, ch, "tcp dport 80 "+c.ctr(p, "acme")+" accept", "acme-http-01:"+r.Get("certificate").Str())
	}
}

// tunnelListeners is a tunnel's allow-from: its outer traffic, visible in the pair it's for.
func (c *compiler) tunnelListeners(p fw.Pair, ch *Chain) {
	for _, tun := range []struct{ path, match string }{
		{"/interface/wireguard", "udp dport %d"}, {"/interface/gre", "meta l4proto 47"}, {"/interface/ipip", "meta l4proto 4"},
		{"/interface/sit", "meta l4proto 41"}, {"/interface/vxlan", "udp dport %d"},
	} {
		o := c.e.Registry.Object(tun.path)
		if o == nil {
			continue
		}
		for _, r := range c.c.Rows(tun.path) {
			if c.off(tun.path, r) || !slices.ContainsFunc(r.Get("allow-from").Items(), func(v schema.Value) bool { return v.Str() == p.From }) {
				continue
			}
			match := tun.match
			if strings.Contains(match, "%d") {
				port := int64(0)
				if tun.path == "/interface/wireguard" {
					lp := r.Get("listen-port")
					if lp.IsZero() || lp.IsWord("auto") {
						if id, ok := c.e.ID(schema.PoolWGPort, r.ID); ok {
							port = int64(id)
						}
					} else {
						port = lp.Int()
					}
				} else {
					port = fw.Get(o, r, "dst-port").Int()
					if port == 0 {
						port = 4789
					}
				}
				if port == 0 {
					continue
				}
				match = fmt.Sprintf(match, port)
			}
			name := r.Get("name").Str()
			c.implicit(p, ch, match+" "+c.counter(RowCounter(r.ID))+" accept", "tunnel-listen:"+name)
		}
	}
}

// checkProbes is the output rule for a health check (A-51's probes). It sits after record-zones, as
// a check's reply needs the zones it's pinned to, and ahead of the operator's rules, as a check that
// can't probe withdraws its route, whatever the rule meant.
func (c *compiler) checkProbes(p fw.Pair, ch *Chain) {
	for _, r := range c.c.Rows("/routing/check") {
		if c.off("/routing/check", r) {
			continue
		}
		// Every target the check has (A-5170), one family: a set when there are several.
		addrs := routing.CheckTargetAddrs(r.Get("target"))
		match := ""
		if routing.CheckFollowsRouter(r.Get("target")) {
			// The router the default goes by changes, and its address is a link-local one: probes
			// out the check's interface to any link-local address (A-3729).
			addrs = []netip.Addr{netip.MustParseAddr("fe80::")}
			match = "oifname " + strconv.Quote(r.Get("source-interface").Str()) + " "
		}
		if len(addrs) == 0 {
			continue
		}
		a := addrs[0]
		var shown []string
		for _, x := range addrs {
			if x.Is4() == a.Is4() {
				shown = append(shown, x.String())
			}
		}
		daddrs := shown[0]
		if len(shown) > 1 {
			daddrs = "{ " + strings.Join(shown, ", ") + " }"
		}
		fam := "ip"
		icmp := "icmp type echo-request"
		if a.Is6() {
			fam, icmp = "ip6", "icmpv6 type echo-request"
		}
		// Only what a probe of this type sends, so this isn't a way for anything else to reach the target.
		port := r.Get("port").Int()
		var what []string
		switch fw.Get(c.e.Registry.Object("/routing/check"), r, "type").Str() {
		case "icmp":
			what = []string{icmp}
		case "dns":
			if port == 0 {
				port = 53
			}
			what = []string{fmt.Sprintf("udp dport %d", port), fmt.Sprintf("tcp dport %d", port)}
		case "http":
			if port == 0 {
				port = 80
			}
			what = []string{fmt.Sprintf("tcp dport %d", port)}
		case "tcp":
			what = []string{fmt.Sprintf("tcp dport %d", port)}
		}
		for _, w := range what {
			daddr := daddrs
			if match != "" {
				daddr = "fe80::/10"
			}
			c.implicit(p, ch, match+fam+" daddr "+daddr+" "+w+" "+c.ctr(p, "check")+" accept", "check-probe:"+r.ID)
		}
	}
}

// defaultRow is the last row. It's where a denied connection's record comes from.
func (c *compiler) defaultRow(pi pairInfo, ch *Chain) {
	p := pi.p
	act := pi.defaultAction()
	key := "D" + p.String()
	verdict := map[string]string{"accept": "accepted", "drop": "dropped", "reject": "rejected"}[act]
	c.out.Log[key] = Meta{Kind: "default", Name: "default-" + act, From: p.From, To: p.To, Verdict: verdict}
	rate := c.logRate
	if pi.explicit && !pi.get("log-default-rate").IsZero() {
		rate = pi.get("log-default-rate").Str()
	}
	if pi.explicit && pi.get("log-default").Bool() {
		prefix := "fw:" + p.String() + ":default-" + act + " "
		c.implicit(p, ch, c.pairLog(pi, PairCounter(p, "default"), "lbp_"+p.From+"."+p.To, rate, c.logStmt(prefix), "implicit:default-log-budget"), "default-log")
	}
	// The noise list leaves out denied packets' records only: an accepted connection is a real
	// event on any pair (A-2662).
	noise := slices.Contains(c.noise, p.String())
	switch {
	case act == "accept" && c.connlog && !pi.stateless():
		c.implicit(p, ch, fmt.Sprintf("%s log group %d prefix %q", FirstPacket, LogGroup, key), "default-record")
	case act != "accept" && c.connlog && c.denied && !noise && !pi.stateless():
		c.implicit(p, ch, fmt.Sprintf("ct state new limit rate %s log group %d prefix %q", rateText(c.logRate), LogGroup, key), "default-record")
	}
	v := act
	if act == "reject" {
		v = rejectStmt(pi.get("reject-with").Str())
	}
	c.implicit(p, ch, c.ctr(p, "default")+" "+v, "default")
}

func rejectStmt(with string) string {
	switch with {
	case "tcp-reset":
		return "reject with tcp reset"
	case "icmp-no-route":
		return "reject with icmpx type no-route"
	case "icmp-address-unreachable":
		return "reject with icmpx type host-unreachable"
	case "icmp-port-unreachable":
		return "reject with icmpx type port-unreachable"
	}
	return "reject with icmpx type admin-prohibited"
}

func ruleName(r schema.Row) string {
	if n := r.Get("name").Str(); n != "" {
		return n
	}
	return r.ID
}

func (c *compiler) compileRule(pi pairInfo, pl placed, ch *Chain) {
	r := pl.row
	p := pi.p
	action := fw.Get(&fw.Rule, r, "action").Str()
	exps, skip := c.expand(&fw.Rule, r, action, false)
	if skip != "" {
		c.out.Notes = append(c.out.Notes, "rule "+ruleName(r)+" isn't compiled: "+skip)
		return
	}
	verdict := map[string]string{"accept": "accepted", "drop": "dropped", "reject": "rejected"}[action]
	logConn := fw.Get(&fw.Rule, r, "record-connections").Str()
	noise := slices.Contains(c.noise, p.String())
	record := c.connlog && !pi.stateless() && logConn != "no" && (action == "accept" || c.denied && !noise)
	key := "r" + r.ID + "/" + p.String()
	if record {
		c.out.Log[key] = Meta{Kind: "rule", RowID: r.ID, Name: ruleName(r), From: p.From, To: p.To, Verdict: verdict,
			Both: logConn == "both" || logConn == "inherit" && c.sendBoth}
	}
	tag := "rule:" + r.ID
	var tos []TimeoutObject
	if action == "accept" && !pi.stateless() {
		// The rule's own first, as the first one set is what a connection keeps, then the pair's.
		for _, o := range append(c.timeouts(fw.Get(&fw.Rule, r, "ct-timeout-policy").Items()), c.pairTimeouts[p]...) {
			if !slices.ContainsFunc(tos, func(x TimeoutObject) bool { return x.Name == o.Name }) {
				tos = append(tos, o)
			}
		}
	}
	var helpers []HelperObj
	if action == "accept" && !pi.stateless() && fw.Get(&fw.Rule, r, "track").Str() != "no" {
		helpers = c.helperObjects(r.Get("helper").Str())
	}
	// The kernel sets a policy on any family's connection (A-171), so a policy of one family on a line
	// of both needs the line split.
	if needsFamilyLines(tos) {
		var split []expansion
		for _, e := range exps {
			if e.fam != 0 {
				split = append(split, e)
				continue
			}
			for _, fam := range []int{4, 6} {
				split = append(split, expansion{fam: fam, text: familyGuard(e.text, fam), pre: familyGuard(e.pre, fam)})
			}
		}
		exps = split
	}
	logLine := func() string {
		prefix := r.Get("log-prefix").Str()
		if prefix == "" {
			prefix = "fw:" + p.String() + ":" + ruleName(r) + " "
		}
		rate := fw.Get(&fw.Rule, r, "log-rate").Str()
		if rate == "" {
			rate = c.logRate
		}
		return c.pairLog(pi, RowCounter(r.ID), "lbr_"+r.ID+"_"+p.From+"."+p.To, rate, c.ruleLogStmt(r, prefix), tag+":log-budget")
	}
	logs := fw.Get(&fw.Rule, r, "log").Bool()
	addSrc, addDst := r.Get("add-src-to-alias").Str(), r.Get("add-dst-to-alias").Str()
	for n, e := range exps {
		limited := e.pre != e.text || !r.Get("quota").IsZero()
		_, ports := c.portMatch(e.text)
		if !limited && (logs || record || addSrc != "" || addDst != "" || ports) {
			// One test of the row's match per packet (A-767): its log, record and alias lines would
			// each repeat the match, so a new packet that doesn't match walked it two to four times.
			// The match goes on one line, which goes to a chain of the row's own holding them, in
			// the same order and with the same tags, then the verdict. A match on protocol and
			// destination port alone goes to a chain too, so a run of them can be one map (A-769).
			ch.add(e.text+" goto "+c.ruleChain(pi, r, e.fam, func(sub *Chain) {
				if logs {
					sub.add(logLine(), tag+":log")
				}
				if record {
					lim := ""
					if action != "accept" {
						lim = "limit rate " + rateText(c.logRate) + " "
					}
					sub.add(fmt.Sprintf("%s %slog group %d prefix %q", FirstPacket, lim, LogGroup, key), tag+":record")
				}
				if addSrc != "" {
					c.addToAlias(sub, "", addSrc, "saddr", fw.Get(&fw.Rule, r, "alias-timeout"), e.fam, tag+":add")
				}
				if addDst != "" {
					c.addToAlias(sub, "", addDst, "daddr", fw.Get(&fw.Rule, r, "alias-timeout"), e.fam, tag+":add")
				}
				sub.add(c.ruleStmts(r, action, tos, helpers, e.fam)+c.ruleVerdict(r, action), tag)
			}), tag+":match")
			continue
		}
		if logs {
			ch.add(e.pre+" "+logLine(), tag+":log")
		}
		if record && !limited {
			lim := ""
			if action != "accept" {
				lim = "limit rate " + rateText(c.logRate) + " "
			}
			// The state first: a packet that isn't a connection's first stops there, before the
			// row's own match, which a new flow's later packets would otherwise walk twice (A-758).
			ch.add(fmt.Sprintf("%s %s %slog group %d prefix %q", FirstPacket, e.text, lim, LogGroup, key), tag+":record")
		}
		stmt := c.ruleStmts(r, action, tos, helpers, e.fam)
		if a := r.Get("add-src-to-alias").Str(); a != "" {
			c.addToAlias(ch, e.pre, a, "saddr", fw.Get(&fw.Rule, r, "alias-timeout"), e.fam, tag+":add")
		}
		if a := r.Get("add-dst-to-alias").Str(); a != "" {
			c.addToAlias(ch, e.pre, a, "daddr", fw.Get(&fw.Rule, r, "alias-timeout"), e.fam, tag+":add")
		}
		v := c.ruleVerdict(r, action)
		if head, count, tail, both := splitCountRate(e); both {
			// The count statement is said once, on the line that jumps to the row's chain for what is
			// over the count; the rate set's full-set line is in that chain, so only a packet over the
			// count can reach it.
			sub := c.chain(fmt.Sprintf("rc_%s_%s.%s_%d", r.ID, p.From, p.To, n), "")
			ch.add(head+" jump "+sub.Name, tag)
			if record {
				sub.add(fmt.Sprintf("ct state new %s %slog group %d prefix %q %s", tail, stmt, LogGroup, key, v), tag)
				sub.add(fmt.Sprintf("ct state != new %s %s%s", tail, stmt, v), tag)
			} else {
				sub.add(tail+" "+stmt+v, tag)
			}
			for _, l := range c.limitLines(r, action, e.pre, count) {
				ch.add(l, tag+":limit-untracked")
			}
			for _, l := range c.limitLines(r, action, "", tail) {
				sub.add(l, tag+":limit-untracked")
			}
			continue
		}
		if record && limited {
			// A limit is a decision each line makes for itself, so a record on its own line could say
			// a connection was passed by a rule whose verdict line didn't match. So it's one line, and
			// the state comes first, so a packet only uses up a limit on the line that's its own.
			ch.add(fmt.Sprintf("ct state new %s %slog group %d prefix %q %s", e.text, stmt, LogGroup, key, v), tag)
			ch.add(fmt.Sprintf("ct state != new %s %s%s", e.text, stmt, v), tag)
			for _, l := range c.limitLines(r, action, e.pre, e.text) {
				ch.add(l, tag+":limit-untracked")
			}
			continue
		}
		ch.add(e.text+" "+stmt+v, tag)
		for _, l := range c.limitLines(r, action, e.pre, e.text) {
			ch.add(l, tag+":limit-untracked")
		}
	}
	c.out.Expansions[r.ID] += len(exps)
	c.out.RowFamily[r.ID] = familyWord(exps)
}

// ruleStmts is what a rule's verdict line does before its verdict: its quota, counter, no-offload mark,
// timeout policies and helpers, each followed by a space.
func (c *compiler) ruleStmts(r schema.Row, action string, tos []TimeoutObject, helpers []HelperObj, fam int) string {
	stmt := ""
	if q := fw.Get(&fw.Rule, r, "quota"); !q.IsZero() {
		stmt = c.quota(r.ID, q.Int()) + " " // ahead of the counter, which then counts what it let through
	}
	if fw.Get(&fw.Rule, r, "counters").Bool() {
		stmt += c.counter(RowCounter(r.ID)) + " "
	}
	if action == "accept" && fw.Get(&fw.Rule, r, "offload").Str() == "no" {
		stmt += fmt.Sprintf("ct mark set ct mark | %s ", hex32(fw.CTNoOffload))
	}
	stmt += timeoutStmts(tos, fam)
	stmt += helperStmts(helpers)
	return stmt
}

// ruleVerdict is a rule's verdict statement.
func (c *compiler) ruleVerdict(r schema.Row, action string) string {
	if action == "reject" {
		return rejectStmt(fw.Get(&fw.Rule, r, "reject-with").Str())
	}
	return action
}

// RuleChain is the name of the chain a rule's matching packets go to in a pair (A-767), with the family
// for a line of one family, as what it holds can differ by family.
func RuleChain(ruleID string, p fw.Pair, fam int) string {
	n := "rl_" + ruleID + "_" + p.From + "." + p.To
	if fam != 0 {
		n += fmt.Sprintf("_%d", fam)
	}
	return n
}

// ruleChain makes a rule's chain in a pair, filling it the first time; a rule's lines of one family in a
// pair share it, as what it holds doesn't depend on the line's match.
func (c *compiler) ruleChain(pi pairInfo, r schema.Row, fam int, fill func(*Chain)) string {
	name := RuleChain(r.ID, pi.p, fam)
	if _, ok := c.chains[name]; !ok {
		fill(c.chain(name, ""))
	}
	return name
}

// addToAlias writes add-src-to-alias: a line of its own, as a full set stops the rule it's in, and the
// verdict mustn't depend on there being room.
func (c *compiler) addToAlias(ch *Chain, text, alias, dir string, to schema.Value, fam int, tag string) {
	c.ensureDyn(alias)
	timeout := ""
	if d, err := schema.ParseDuration(to.Str()); err == nil && d > 0 {
		timeout = " timeout " + schema.FormatDuration(d)
	}
	if text != "" {
		text += " "
	}
	if fam == 0 {
		ch.add(fmt.Sprintf("meta nfproto ipv4 %sadd @ld_%s_v4 { ip %s%s }", text, alias, dir, timeout), tag)
		ch.add(fmt.Sprintf("meta nfproto ipv6 %sadd @ld_%s_v6 { ip6 %s%s }", text, alias, dir, timeout), tag)
		return
	}
	word, set := "ip", "ld_"+alias+"_v4"
	if fam == 6 {
		word, set = "ip6", "ld_"+alias+"_v6"
	}
	ch.add(fmt.Sprintf("%sadd @%s { %s %s%s }", text, set, word, dir, timeout), tag)
}

func familyWord(exps []expansion) string {
	has4, has6 := false, false
	for _, e := range exps {
		has4 = has4 || e.fam == 4 || e.fam == 0
		has6 = has6 || e.fam == 6 || e.fam == 0
	}
	switch {
	case has4 && has6:
		return "both"
	case has4:
		return "ipv4"
	case has6:
		return "ipv6"
	}
	return "none"
}

// l2tpSessions is the L2TP clients' session interfaces, which nothing offloads.
func (c *compiler) l2tpSessions() []string {
	var out []string
	for _, r := range c.c.Rows("/interface/l2tp-client") {
		if !c.off("/interface/l2tp-client", r) {
			out = append(out, r.Get("name").Str())
		}
	}
	sort.Strings(out)
	return out
}

// off reports whether a row of a path is disabled as it is now: the config's value, or a trigger's hold
// over it through the managed layer, which the raw config does not carry. A row the effective
// view does not know is read as the config has it.
func (c *compiler) off(path string, r schema.Row) bool {
	if c.e == nil {
		// raw-disabled: the accessor itself: a tree with no effective view, as a test builds, reads the row as configured
		return r.Get("disabled").Bool()
	}
	if c.rowOff == nil {
		c.rowOff = map[string]map[string]bool{}
	}
	m, ok := c.rowOff[path]
	if !ok {
		m = map[string]bool{}
		for _, er := range c.e.Rows(path) {
			m[er.ID] = !er.Enabled()
		}
		c.rowOff[path] = m
	}
	if v, ok := m[r.ID]; ok {
		return v
	}
	// raw-disabled: the accessor itself: a row the effective view does not know is read as configured
	return r.Get("disabled").Bool()
}

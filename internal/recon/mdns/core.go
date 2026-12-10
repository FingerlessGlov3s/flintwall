package mdns

import (
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// Port is mDNS's.
const Port = 5353

// Reasons a packet, question or record isn't relayed. Packet-level ones count once a packet;
// the rest count each question or record.
const (
	DropNotListed     = "not-listed"
	DropNotFromAddr   = "not-from-address"
	DropNotInstance   = "not-instance-name"
	DropLinkLocal     = "link-local-only"
	DropNameConflict  = "name-conflict"
	DropOwnPacket     = "own-packet"
	DropRateLimit     = "rate-limit"
	DropLegacyUnicast = "legacy-unicast"
	DropBadTTL        = "bad-ttl"
	DropOffLink       = "off-link"
	DropClaimLimit    = "claim-limit"
	DropMalformed     = "malformed"
)

// Reasons lists every reason, in the order status shows them.
var Reasons = []string{DropNotListed, DropNotFromAddr, DropNotInstance, DropLinkLocal, DropNameConflict, DropOwnPacket, DropRateLimit, DropLegacyUnicast, DropBadTTL, DropOffLink, DropClaimLimit, DropMalformed}

// How long a name checked on an interface stays checked, and how long a relayed answer waits for
// a claim to the name to arrive after asking.
const (
	CheckFor  = time.Minute
	CheckWait = 300 * time.Millisecond
	minClaim  = 2 * time.Minute
	// MaxClaimTTL caps how long one claim lives, whatever TTL the sender wrote (RFC 6762 names 75
	// minutes at most for host records).
	MaxClaimTTL = 2 * time.Hour
	// MaxClaimsPerInterface and MaxClaimsPerSource bound the claim table. A host on a relayed
	// link chooses the names and the TTL it claims, so the table must not grow with them.
	MaxClaimsPerInterface = 8192
	MaxClaimsPerSource    = 256
	// ClaimRate and ClaimBurst limit how many records per second an interface learns claims from,
	// before the table is touched.
	ClaimRate  = 512
	ClaimBurst = 2048
	// MaxCheckedPerInterface and MaxCheckedPerSource bound the names a relay has asked one link
	// about within CheckFor, and the share of them one source's packets may take: a packet
	// whose new names would pass either is not relayed, and is counted as a claim-limit drop.
	MaxCheckedPerInterface = 8192
	MaxCheckedPerSource    = 1024
)

// Rule is one relay rule, as the core runs it.
type Rule struct {
	ID, Name string
	From, To []string
	Both     bool
	// Services are lower case, _name._tcp, or any.
	Services []string
	V4, V6   bool
	// FromAddr empty is any.
	FromAddr []netip.Prefix
	// Instance patterns, lower case. Empty is any.
	Instance []string
	Rate     int
}

func (r Rule) any() bool { return slices.Contains(r.Services, "any") }

// Packet is one received datagram.
type Packet struct {
	Fam int // 4 or 6
	If  string
	Src netip.AddrPort
	// TTL is the IP TTL or hop limit. Anything but 255 is dropped (RFC 6762 section 11), so a packet
	// that does not say is dropped too.
	TTL  int
	Data []byte
}

// Out is one datagram to send to the group, on an interface.
type Out struct {
	Fam  int
	If   string
	Data []byte
}

// Seen is a service instance the rule relayed.
type Seen struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Host      string   `json:"host"`
	Port      int      `json:"port"`
	Addresses []string `json:"addresses"`
	Interface string   `json:"interface"`
	Source    string   `json:"source"`
	LastSeen  string   `json:"last-seen"`

	until   time.Time // when the SRV record runs out
	hostKey string
}

// Conflict is a name not relayed because a host on the other side claims it.
type Conflict struct {
	Name          string `json:"name"`
	FromInterface string `json:"from-interface"`
	FromAddress   string `json:"from-address"`
	ToInterface   string `json:"to-interface"`
	ClaimedBy     string `json:"claimed-by"`
	Time          string `json:"time"`

	at time.Time
}

// The most a rule keeps of what it has seen (A-1093). A device on the From side chooses the
// instance and host names it announces, so what the rule remembers must not grow with them.
const (
	// MaxSeenPerRule bounds the service instances a rule lists, and so the hosts it follows.
	MaxSeenPerRule = 2048
	// MaxSeenPerSource bounds how many of those one source address holds, so one noisy or hostile
	// device cannot push the others out.
	MaxSeenPerSource = 128
	// MaxConflictsPerRule bounds the name conflicts listed; the oldest go first.
	MaxConflictsPerRule = 256
	// ConflictKeep is how long a conflict stays listed after it was last hit.
	ConflictKeep = time.Hour
)

// Stats is one rule's counters.
type Stats struct {
	Queries   map[string]uint64 `json:"queries-relayed"`
	Answers   map[string]uint64 `json:"answers-relayed"`
	Goodbyes  map[string]uint64 `json:"goodbyes-relayed"`
	Dropped   map[string]uint64 `json:"dropped"`
	Seen      []Seen            `json:"seen"`
	Conflicts []Conflict        `json:"name-conflicts"`
}

type claim struct {
	seq   uint64 // arrival order, for making room
	until time.Time
	by    netip.Addr
}

type bucket struct {
	tokens float64
	last   time.Time
}

type ruleState struct {
	r         Rule
	queries   [2]uint64
	answers   [2]uint64
	goodbyes  [2]uint64
	dropped   map[string]uint64
	seen      map[string]Seen
	bySource  map[string]map[string]struct{} // keys of seen per source address
	hostRefs  map[string]int                 // entries of seen per host
	conflicts map[string]Conflict
	// hosts are SRV targets the rule relayed, to when the SRV runs out: their address questions are
	// relayed too.
	hosts  map[string]time.Time
	bucket [2]bucket
}

type pending struct {
	rule string
	pkt  Packet
	msg  *Msg
	dst  string
	due  time.Time
}

// Core is the relay with no sockets: packets in, packets out. Safe for one caller at a time per
// method, under its own lock.
type Core struct {
	mu    sync.Mutex
	rules []*ruleState
	// claims are names hosts on a link answer or probe for: interface, then name key.
	claims map[string]map[string]claim
	// claimBy counts the claims each source address holds, per interface; claimBkt is the rate limit
	// on learning, per interface.
	claimBy map[string]map[netip.Addr]int
	// claimQ and claimSrcQ are the claims of each interface, and of each source on it, in arrival order.
	claimQ    map[string][]claimRef
	claimSrcQ map[string]map[netip.Addr][]claimRef
	claimSeq  uint64
	claimBkt  map[string]*bucket
	// checked are names the relay asked a link about before relaying them into it.
	checked map[string]map[string]time.Time
	// checkedBy is, for each interface, the source whose packet put each checked name there, and
	// checkedN how many names each source holds, for the per-source share.
	checkedBy map[string]map[string]netip.Addr
	checkedN  map[string]map[netip.Addr]int
	// checkedQ and checkedSrcQ are the checked names of each interface, and of each source on it, in
	// the order they were asked, so making room takes the oldest without walking the table.
	checkedQ    map[string][]checkedRef
	checkedSrcQ map[string]map[netip.Addr][]checkedRef
	pending   []pending
	// Own reports whether an address is the box's own.
	Own func(netip.Addr) bool
	// OnLink reports whether a source address is on the link of an interface. Nil checks nothing.
	OnLink func(ifname string, a netip.Addr) bool
}

// NewCore returns an empty core.
func NewCore(own func(netip.Addr) bool) *Core {
	return &Core{claimQ: map[string][]claimRef{}, claimSrcQ: map[string]map[netip.Addr][]claimRef{}, claims: map[string]map[string]claim{}, claimBy: map[string]map[netip.Addr]int{}, claimBkt: map[string]*bucket{}, checked: map[string]map[string]time.Time{}, checkedBy: map[string]map[string]netip.Addr{}, checkedN: map[string]map[netip.Addr]int{}, checkedQ: map[string][]checkedRef{}, checkedSrcQ: map[string]map[netip.Addr][]checkedRef{}, Own: own}
}

// SetRules replaces the rules. A rule whose definition didn't change keeps its counters and what it
// has seen.
func (c *Core) SetRules(rules []Rule) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := map[string]*ruleState{}
	for _, s := range c.rules {
		old[s.r.ID] = s
	}
	var next []*ruleState
	for _, r := range rules {
		if s, ok := old[r.ID]; ok {
			s.r = r
			next = append(next, s)
			continue
		}
		next = append(next, &ruleState{r: r, dropped: map[string]uint64{}, seen: map[string]Seen{}, bySource: map[string]map[string]struct{}{}, hostRefs: map[string]int{}, conflicts: map[string]Conflict{}, hosts: map[string]time.Time{}})
	}
	c.rules = next
	var keep []pending
	for _, p := range c.pending {
		for _, s := range next {
			if s.r.ID == p.rule {
				keep = append(keep, p)
			}
		}
	}
	c.pending = keep
}

// Rules returns the rules running.
func (c *Core) Rules() []Rule {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Rule, len(c.rules))
	for i, s := range c.rules {
		out[i] = s.r
	}
	return out
}

// Interfaces lists every interface a rule names, sorted.
func (c *Core) Interfaces() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	set := map[string]bool{}
	for _, s := range c.rules {
		for _, i := range append(slices.Clone(s.r.From), s.r.To...) {
			set[i] = true
		}
	}
	var out []string
	for i := range set {
		out = append(out, i)
	}
	sort.Strings(out)
	return out
}

// Families says which families any rule wants.
func (c *Core) Families() (v4, v6 bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.rules {
		v4 = v4 || s.r.V4
		v6 = v6 || s.r.V6
	}
	return
}

// Stats returns a rule's counters, by id.
func (c *Core) Stats(id string, now time.Time) (Stats, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, s := range c.rules {
		if s.r.ID != id {
			continue
		}
		fam := func(v [2]uint64) map[string]uint64 { return map[string]uint64{"ipv4": v[0], "ipv6": v[1]} }
		st := Stats{Queries: fam(s.queries), Answers: fam(s.answers), Goodbyes: fam(s.goodbyes), Dropped: map[string]uint64{}, Seen: []Seen{}, Conflicts: []Conflict{}}
		for _, r := range Reasons {
			st.Dropped[r] = s.dropped[r]
		}
		for _, v := range s.seen {
			st.Seen = append(st.Seen, v)
		}
		sort.Slice(st.Seen, func(i, j int) bool { return st.Seen[i].Name < st.Seen[j].Name })
		for _, v := range s.conflicts {
			st.Conflicts = append(st.Conflicts, v)
		}
		sort.Slice(st.Conflicts, func(i, j int) bool { return st.Conflicts[i].Name < st.Conflicts[j].Name })
		return st, true
	}
	return Stats{}, false
}

func famIndex(f int) int {
	if f == 6 {
		return 1
	}
	return 0
}

// Handle takes one received packet and returns what to send now.
func (c *Core) Handle(now time.Time, p Packet) []Out {
	c.mu.Lock()
	defer c.mu.Unlock()
	var involved []*ruleState
	for _, s := range c.rules {
		if (p.Fam == 4 && !s.r.V4) || (p.Fam == 6 && !s.r.V6) {
			continue
		}
		if slices.Contains(s.r.From, p.If) || slices.Contains(s.r.To, p.If) {
			involved = append(involved, s)
		}
	}
	if len(involved) == 0 {
		return nil
	}
	src := p.Src.Addr().Unmap()
	if c.Own != nil && c.Own(src) {
		for _, s := range involved {
			s.dropped[DropOwnPacket]++
		}
		return nil
	}
	// RFC 6762 section 11: a packet that did not come from this link, or crossed a router, is not
	// mDNS from a neighbour. Checked before the packet is read, so none of it is believed.
	if p.TTL != 255 {
		for _, s := range involved {
			s.dropped[DropBadTTL]++
		}
		return nil
	}
	if c.OnLink != nil && !c.OnLink(p.If, src) {
		for _, s := range involved {
			s.dropped[DropOffLink]++
		}
		return nil
	}
	m, err := Parse(p.Data)
	if err != nil {
		// Counted, so a device whose announcements are cut short or use a form the parser refuses
		// shows in the status instead of just not being relayed.
		for _, s := range involved {
			s.dropped[DropMalformed]++
		}
		return nil
	}
	if p.Src.Port() != Port {
		for _, s := range involved {
			s.dropped[DropLegacyUnicast]++
		}
		return nil
	}
	c.learnClaims(now, p.If, src, m, involved)
	var out []Out
	for _, s := range involved {
		fromSide := slices.Contains(s.r.From, p.If)
		var dst []string
		if fromSide {
			dst = s.r.To
		} else {
			dst = s.r.From
		}
		if m.Response() {
			if fromSide || s.r.Both {
				out = append(out, c.response(now, s, p, m, dst)...)
			}
		} else if !fromSide || s.r.Both {
			out = append(out, c.query(now, s, p, m, dst)...)
		}
	}
	return out
}

// learnClaims records the unique names a link's hosts answer for, and those they probe for. The
// table is bounded: the lifetime is clamped, the interface learns at a limited rate, a source holds a
// limited number, and what is refused is counted in each involved rule's dropped.
func (c *Core) learnClaims(now time.Time, ifname string, src netip.Addr, m *Msg, involved []*ruleState) {
	add := func(n Name, ttl uint32) {
		if !c.claimToken(now, ifname) {
			c.claimRefused(involved)
			return
		}
		d := time.Duration(ttl) * time.Second
		if ttl > uint32(MaxClaimTTL/time.Second) {
			d = MaxClaimTTL
		}
		if d < minClaim {
			d = minClaim
		}
		c.setClaim(ifname, n.Key(), claim{until: now.Add(d), by: src})
	}
	if m.Response() {
		for _, sec := range [][]RR{m.Answers, m.Additional} {
			for _, rr := range sec {
				if rr.Flush && rr.TTL > 0 {
					add(rr.Name, rr.TTL)
				}
			}
		}
		return
	}
	// A probe is a query with what it wants to claim in its authority section (RFC 6762 section 8.1).
	for _, rr := range m.Authority {
		add(rr.Name, rr.TTL)
	}
}

func (c *Core) claimRefused(involved []*ruleState) {
	for _, s := range involved {
		s.dropped[DropClaimLimit]++
	}
}

// claimToken takes one from the interface's learning budget.
func (c *Core) claimToken(now time.Time, ifname string) bool {
	b := c.claimBkt[ifname]
	if b == nil {
		b = &bucket{tokens: ClaimBurst, last: now}
		c.claimBkt[ifname] = b
	}
	if now.After(b.last) {
		b.tokens += now.Sub(b.last).Seconds() * ClaimRate
		b.last = now
	}
	if b.tokens > ClaimBurst {
		b.tokens = ClaimBurst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// setClaim stores a claim, putting the oldest of the source's own out when it holds too many, and
// the oldest on the interface when the interface does. Oldest is by arrival, from a queue each, so
// making room costs a step and not a walk of the table.
func (c *Core) setClaim(ifname, key string, cl claim) {
	m := c.claims[ifname]
	if m == nil {
		m = map[string]claim{}
		c.claims[ifname] = m
	}
	by := c.claimBy[ifname]
	if by == nil {
		by = map[netip.Addr]int{}
		c.claimBy[ifname] = by
	}
	if old, ok := m[key]; ok {
		c.uncount(ifname, old.by)
	}
	c.claimSeq++
	cl.seq = c.claimSeq
	m[key] = cl
	by[cl.by]++
	ref := claimRef{key: key, seq: cl.seq}
	c.claimQ[ifname] = c.compact(ifname, append(c.claimQ[ifname], ref), len(m))
	sq := c.claimSrcQ[ifname]
	if sq == nil {
		sq = map[netip.Addr][]claimRef{}
		c.claimSrcQ[ifname] = sq
	}
	sq[cl.by] = c.compact(ifname, append(sq[cl.by], ref), by[cl.by])
	if by[cl.by] > MaxClaimsPerSource {
		sq[cl.by] = c.evictOldest(ifname, key, sq[cl.by])
	}
	if len(m) > MaxClaimsPerInterface {
		c.claimQ[ifname] = c.evictOldest(ifname, key, c.claimQ[ifname])
	}
}

type claimRef struct {
	key string
	seq uint64
}

// live says whether a queued reference is still the claim stored under its key.
func (c *Core) live(ifname string, r claimRef) bool {
	x, ok := c.claims[ifname][r.key]
	return ok && x.seq == r.seq
}

// compact drops the references that no longer name a claim once a queue is more than twice what it
// should hold, so refreshes and sweeps do not grow it without end.
func (c *Core) compact(ifname string, q []claimRef, want int) []claimRef {
	if len(q) <= 2*want+64 {
		return q
	}
	out := q[:0]
	for _, r := range q {
		if c.live(ifname, r) {
			out = append(out, r)
		}
	}
	return out
}

// evictOldest removes the oldest live claim of a queue, never the one just made, and returns the queue.
func (c *Core) evictOldest(ifname, keep string, q []claimRef) []claimRef {
	for len(q) > 0 {
		r := q[0]
		if !c.live(ifname, r) {
			q = q[1:]
			continue
		}
		if r.key == keep {
			return q
		}
		x := c.claims[ifname][r.key]
		delete(c.claims[ifname], r.key)
		c.uncount(ifname, x.by)
		return q[1:]
	}
	return q
}

func (c *Core) uncount(ifname string, a netip.Addr) {
	by := c.claimBy[ifname]
	if by[a] <= 1 {
		delete(by, a)
		delete(c.claimSrcQ[ifname], a)
	} else {
		by[a]--
	}
}

func (c *Core) claimed(now time.Time, ifname string, n Name) (netip.Addr, bool) {
	cl, ok := c.claims[ifname][n.Key()]
	if !ok || now.After(cl.until) {
		return netip.Addr{}, false
	}
	return cl.by, true
}

func (c *Core) take(now time.Time, s *ruleState, fam int) bool {
	b := &s.bucket[famIndex(fam)]
	rate := float64(s.r.Rate)
	if b.last.IsZero() {
		b.tokens, b.last = rate, now
	}
	b.tokens += now.Sub(b.last).Seconds() * rate
	if b.tokens > rate {
		b.tokens = rate
	}
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

var (
	local    = Name{"local"}
	enumName = Name{"_services", "_dns-sd", "_udp", "local"}
)

// typeOf reads the service type a name ends in: _name._tcp.local, as "_name._tcp", and how many
// labels come before it.
func typeOf(n Name) (string, int, bool) {
	if len(n) < 3 || !n.HasSuffix(local) {
		return "", 0, false
	}
	proto := strings.ToLower(n[len(n)-2])
	svc := strings.ToLower(n[len(n)-3])
	if (proto != "_tcp" && proto != "_udp") || !strings.HasPrefix(svc, "_") {
		return "", 0, false
	}
	return svc + "." + proto, len(n) - 3, true
}

func (r Rule) lists(t string) bool { return r.any() || slices.Contains(r.Services, t) }

func (r Rule) instanceOK(label string) bool {
	if len(r.Instance) == 0 {
		return true
	}
	l := strings.ToLower(label)
	for _, p := range r.Instance {
		if glob(p, l) {
			return true
		}
	}
	return false
}

// glob matches with * as any run of characters.
func glob(p, s string) bool {
	// The two-pointer wildcard match: remember the last * and where it has matched to, and on a
	// mismatch let that * take one byte more. At most len(p)*len(s) steps.
	pi, si := 0, 0
	star, mark := -1, 0
	for si < len(s) {
		switch {
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, si
			pi++
		case pi < len(p) && p[pi] == s[si]:
			pi++
			si++
		case star >= 0:
			mark++
			pi, si = star+1, mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}

// questionOK says whether a question is for what the rule lists, and if not, why.
func (c *Core) questionOK(now time.Time, s *ruleState, q Question) string {
	n := q.Name
	if n.Key() == enumName.Key() {
		return ""
	}
	t, before, ok := typeOf(n)
	if ok && s.r.lists(t) {
		switch {
		case before == 0:
			return ""
		case before == 2 && strings.EqualFold(n[1], "_sub"):
			return ""
		case before == 1:
			if s.r.instanceOK(n[0]) {
				return ""
			}
			return DropNotInstance
		}
	}
	if until, ok := s.hosts[n.Key()]; ok && now.Before(until) {
		switch q.Type {
		case TypeA, TypeAAAA, TypeANY, TypeNSEC:
			return ""
		}
	}
	return DropNotListed
}

// query relays a query's allowed questions, and nothing else: no known answers, no authority
// records, and no unicast-response bit.
func (c *Core) query(now time.Time, s *ruleState, p Packet, m *Msg, dst []string) []Out {
	var qs []Question
	for _, q := range m.Questions {
		if why := c.questionOK(now, s, q); why != "" {
			s.dropped[why]++
			continue
		}
		q.QU = false
		qs = append(qs, q)
	}
	if len(qs) == 0 {
		return nil
	}
	if !c.take(now, s, p.Fam) {
		s.dropped[DropRateLimit]++
		return nil
	}
	data, err := (&Msg{Questions: qs}).Pack()
	if err != nil {
		return nil
	}
	s.queries[famIndex(p.Fam)]++
	var out []Out
	for _, d := range dst {
		out = append(out, Out{Fam: p.Fam, If: d, Data: data})
	}
	return out
}

func linkLocal(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLinkLocalUnicast()
}

// kept is a response cut to what the rule relays, before name clashes, which depend on where it
// goes.
type kept struct {
	answers, additional []RR
	// instances maps an instance name's key to its SRV target's key, for clash checks.
	instances map[string]string
	drops     map[string]uint64
}

// filter cuts a response to the rule's types and instances, and takes out link-local addresses.
func (c *Core) filter(now time.Time, s *ruleState, m *Msg) kept {
	k := kept{instances: map[string]string{}, drops: map[string]uint64{}}
	all := append(slices.Clone(m.Answers), m.Additional...)
	instOK := map[string]bool{}
	hosts := map[string]bool{}
	// Instances first: an SRV or TXT owner, or a PTR target, of a listed type.
	for _, rr := range all {
		var inst Name
		switch rr.Type {
		case TypeSRV, TypeTXT:
			inst = rr.Name
		case TypePTR:
			inst = rr.Target
		default:
			continue
		}
		t, before, ok := typeOf(inst)
		if !ok || before != 1 || !s.r.lists(t) {
			continue
		}
		instOK[inst.Key()] = s.r.instanceOK(inst[0])
		if rr.Type == TypeSRV && instOK[inst.Key()] {
			hosts[rr.Target.Key()] = true
			k.instances[inst.Key()] = rr.Target.Key()
		}
	}
	keep := func(rr RR) (bool, string) {
		switch rr.Type {
		case TypePTR:
			if rr.Name.Key() == enumName.Key() {
				t, before, ok := typeOf(rr.Target)
				if ok && before == 0 && s.r.lists(t) {
					return true, ""
				}
				return false, DropNotListed
			}
			t, before, ok := typeOf(rr.Name)
			if !ok || !s.r.lists(t) || (before != 0 && !(before == 2 && strings.EqualFold(rr.Name[1], "_sub"))) {
				return false, DropNotListed
			}
			if ok, known := instOK[rr.Target.Key()]; known && !ok {
				return false, DropNotInstance
			}
			if _, tb, ok := typeOf(rr.Target); !ok || tb != 1 {
				return false, DropNotListed
			}
			if !s.r.instanceOK(rr.Target[0]) {
				return false, DropNotInstance
			}
			return true, ""
		case TypeSRV, TypeTXT:
			ok, known := instOK[rr.Name.Key()]
			if !known {
				return false, DropNotListed
			}
			if !ok {
				return false, DropNotInstance
			}
			return true, ""
		case TypeA, TypeAAAA:
			until, follow := s.hosts[rr.Name.Key()]
			if !hosts[rr.Name.Key()] && !(follow && now.Before(until)) && !s.r.any() {
				return false, DropNotListed
			}
			if linkLocal(rr.Addr) {
				return false, DropLinkLocal
			}
			return true, ""
		case TypeNSEC:
			key := rr.Name.Key()
			if ok := instOK[key]; ok || hosts[key] {
				return true, ""
			}
			return false, DropNotListed
		}
		return false, DropNotListed
	}
	for i, sec := range [][]RR{m.Answers, m.Additional} {
		for _, rr := range sec {
			ok, why := keep(rr)
			if !ok {
				k.drops[why]++
				continue
			}
			if i == 0 {
				k.answers = append(k.answers, rr)
			} else {
				k.additional = append(k.additional, rr)
			}
		}
	}
	return k
}

// checkedRef is a queued reference to a checked name: live while the name is still held by the same
// source, asked at the same time.
type checkedRef struct {
	key string
	src netip.Addr
	at  time.Time
}

func (c *Core) checkedLive(d string, r checkedRef) bool {
	at, ok := c.checked[d][r.key]
	return ok && at.Equal(r.at) && c.checkedBy[d][r.key] == r.src
}

// checkedCompact drops dead references once a queue is more than twice what it should hold.
func (c *Core) checkedCompact(d string, q []checkedRef, want int) []checkedRef {
	if len(q) <= 2*want+64 {
		return q
	}
	out := q[:0]
	for _, r := range q {
		if c.checkedLive(d, r) {
			out = append(out, r)
		}
	}
	return out
}

// noteChecked records that a link was asked about a name, for the packet's source.
func (c *Core) noteChecked(d, key string, src netip.Addr, now time.Time) {
	if c.checked[d] == nil {
		c.checked[d] = map[string]time.Time{}
	}
	if c.checkedBy[d] == nil {
		c.checkedBy[d] = map[string]netip.Addr{}
		c.checkedN[d] = map[netip.Addr]int{}
		c.checkedSrcQ[d] = map[netip.Addr][]checkedRef{}
	}
	if old, ok := c.checkedBy[d][key]; ok {
		c.uncheck(d, old)
	}
	c.checked[d][key] = now
	c.checkedBy[d][key] = src
	c.checkedN[d][src]++
	ref := checkedRef{key, src, now}
	c.checkedQ[d] = c.checkedCompact(d, append(c.checkedQ[d], ref), len(c.checked[d]))
	c.checkedSrcQ[d][src] = c.checkedCompact(d, append(c.checkedSrcQ[d][src], ref), c.checkedN[d][src])
}

// CheckedFloor is how many checked names a source is always given room for, however full the link's
// table is and whoever holds it: the oldest name on the link goes for them. So many sources that each
// hold a few names cannot lock a quiet device out, while a source that already holds more
// than this takes only a place a heavier source holds.
const CheckedFloor = 16

// dropChecked removes one checked name.
func (c *Core) dropChecked(d string, r checkedRef) {
	c.uncheck(d, r.src)
	delete(c.checked[d], r.key)
	delete(c.checkedBy[d], r.key)
}

// makeRoomChecked makes room for n more checked names on d for a source within its own share, when the
// link's table is full. The oldest name of the source holding the most goes, as long as that source
// holds more than this one would after the add, so sources that fill the table between them do not
// keep a quiet device's announcements from being relayed. A source that would still hold
// no more than CheckedFloor takes the link's oldest name when nobody holds more than it would.
// An evicted name is only asked about again. Each step is a queue pop and the heaviest
// source is looked for once for every batch it gives up, not once for every name.
func (c *Core) makeRoomChecked(d string, src netip.Addr, n int) {
	for len(c.checked[d])+n > MaxCheckedPerInterface {
		var victim netip.Addr
		most, second := 0, 0
		for a, k := range c.checkedN[d] {
			switch {
			case k > most || k == most && a.Less(victim):
				victim, second, most = a, most, k
			case k > second:
				second = k
			}
		}
		mine := c.checkedN[d][src] + n
		if most == 0 {
			return
		}
		if most > mine {
			// Take from the heaviest while it still holds more than the next heaviest and more than
			// this source would, then look again.
			q := c.checkedSrcQ[d][victim]
			stop := max(second, mine)
			before := len(c.checked[d])
			// At least one goes (sources tied for heaviest give one each in turn).
			for first := true; len(c.checked[d])+n > MaxCheckedPerInterface && (first || c.checkedN[d][victim] > stop) && len(q) > 0; {
				r := q[0]
				q = q[1:]
				if c.checkedLive(d, r) {
					c.dropChecked(d, r)
					first = false
				}
			}
			if _, ok := c.checkedSrcQ[d][victim]; ok {
				c.checkedSrcQ[d][victim] = q
			}
			if len(c.checked[d]) == before {
				return // the queue held nothing live: no room can be made, so the packet is refused
			}
			continue
		}
		if mine > CheckedFloor {
			return
		}
		// The link's oldest name, whoever holds it.
		q := c.checkedQ[d]
		done := false
		for len(q) > 0 && !done {
			r := q[0]
			q = q[1:]
			if c.checkedLive(d, r) {
				c.dropChecked(d, r)
				done = true
			}
		}
		c.checkedQ[d] = q
		if !done {
			return
		}
	}
}

func (c *Core) uncheck(d string, src netip.Addr) {
	if c.checkedN[d][src] <= 1 {
		delete(c.checkedN[d], src)
		delete(c.checkedSrcQ[d], src)
	} else {
		c.checkedN[d][src]--
	}
}

// uniqueNames are the names in what's kept that a host could claim: instances and hosts.
func (k kept) uniqueNames() []Name {
	seen := map[string]bool{}
	var out []Name
	for _, rr := range append(slices.Clone(k.answers), k.additional...) {
		var n Name
		switch rr.Type {
		case TypeSRV, TypeTXT, TypeA, TypeAAAA:
			n = rr.Name
		case TypePTR:
			n = rr.Target
		default:
			continue
		}
		if !seen[n.Key()] {
			seen[n.Key()] = true
			out = append(out, n)
		}
	}
	return out
}

// response relays an answer, into each interface of dst on its own, as clashes depend on the link.
func (c *Core) response(now time.Time, s *ruleState, p Packet, m *Msg, dst []string) []Out {
	src := p.Src.Addr().Unmap()
	if len(s.r.FromAddr) > 0 && !slices.ContainsFunc(s.r.FromAddr, func(pr netip.Prefix) bool { return pr.Contains(src) }) {
		s.dropped[DropNotFromAddr]++
		return nil
	}
	k := c.filter(now, s, m)
	for why, n := range k.drops {
		s.dropped[why] += n
	}
	if len(k.answers)+len(k.additional) == 0 {
		return nil
	}
	if !c.take(now, s, p.Fam) {
		s.dropped[DropRateLimit]++
		return nil
	}
	var out []Out
	for _, d := range dst {
		// Names nobody on d has been asked about yet are asked about first, and the answer waits.
		// So does one asked about a moment ago, whose answer may still be coming: the other
		// family's copy of an announcement mustn't overtake the first's question.
		var ask []Question
		due := now
		var fresh []Name
		for _, n := range k.uniqueNames() {
			if _, ok := c.claimed(now, d, n); ok {
				continue
			}
			if at, ok := c.checked[d][n.Key()]; ok && now.Sub(at) < CheckFor {
				if wait := at.Add(CheckWait); wait.After(due) {
					due = wait
				}
				continue
			}
			fresh = append(fresh, n)
		}
		if len(fresh) > 0 && c.checkedN[d][src]+len(fresh) <= MaxCheckedPerSource {
			c.makeRoomChecked(d, src, len(fresh))
		}
		if len(fresh) > 0 && (len(c.checked[d])+len(fresh) > MaxCheckedPerInterface || c.checkedN[d][src]+len(fresh) > MaxCheckedPerSource) {
			s.dropped[DropClaimLimit]++
			continue
		}
		for _, n := range fresh {
			c.noteChecked(d, n.Key(), src, now)
			ask = append(ask, Question{Name: n, Type: TypeANY, Class: classIN})
		}
		if len(ask) > 0 {
			if data, err := (&Msg{Questions: ask}).Pack(); err == nil {
				out = append(out, Out{Fam: p.Fam, If: d, Data: data})
			}
			c.pending = append(c.pending, pending{rule: s.r.ID, pkt: p, msg: m, dst: d, due: now.Add(CheckWait)})
			continue
		}
		if due.After(now) {
			c.pending = append(c.pending, pending{rule: s.r.ID, pkt: p, msg: m, dst: d, due: due})
			continue
		}
		if o, ok := c.send(now, s, p, k, d); ok {
			out = append(out, o)
		}
	}
	return out
}

// send takes out what a host on d claims, and builds the packet.
func (c *Core) send(now time.Time, s *ruleState, p Packet, k kept, d string) (Out, bool) {
	clash := map[string]netip.Addr{}
	for _, n := range k.uniqueNames() {
		if by, ok := c.claimed(now, d, n); ok {
			clash[n.Key()] = by
		}
	}
	// An instance whose host is claimed goes too, or a client would look its host up on d.
	for inst, host := range k.instances {
		if by, ok := clash[host]; ok {
			if _, already := clash[inst]; !already {
				clash[inst] = by
			}
		}
	}
	src := p.Src.Addr().Unmap()
	strip := func(rrs []RR) []RR {
		var out []RR
		for _, rr := range rrs {
			n := rr.Name
			if rr.Type == TypePTR {
				n = rr.Target
			}
			if by, ok := clash[n.Key()]; ok {
				s.dropped[DropNameConflict]++
				key := d + "|" + n.Key()
				s.noteConflict(key, Conflict{Name: n.String(), FromInterface: p.If, FromAddress: src.String(), ToInterface: d,
					ClaimedBy: by.String(), Time: now.UTC().Format(time.RFC3339), at: now})
				continue
			}
			out = append(out, rr)
		}
		return out
	}
	ans, add := strip(k.answers), strip(k.additional)
	if len(ans)+len(add) == 0 {
		return Out{}, false
	}
	data, err := (&Msg{Flags: 0x8400, Answers: ans, Additional: add}).Pack()
	if err != nil {
		return Out{}, false
	}
	fi := famIndex(p.Fam)
	s.answers[fi]++
	addrs := map[string][]string{}
	for _, rr := range append(slices.Clone(ans), add...) {
		if rr.TTL == 0 {
			s.goodbyes[fi]++
		}
		if rr.Type == TypeA || rr.Type == TypeAAAA {
			addrs[rr.Name.Key()] = append(addrs[rr.Name.Key()], rr.Addr.Unmap().String())
		}
	}
	for _, rr := range append(slices.Clone(ans), add...) {
		if rr.Type != TypeSRV {
			continue
		}
		key := p.If + "|" + rr.Name.Key()
		if rr.TTL == 0 {
			// The stored entry's host goes with it unless another instance uses it, and the
			// host the goodbye names goes only if no instance uses that either: the goodbye's
			// target is the sender's to choose.
			s.forget(key)
			if t := rr.Target.Key(); s.hostRefs[t] == 0 {
				delete(s.hosts, t)
			}
			continue
		}
		t, _, _ := typeOf(rr.Name)
		host := rr.Target.Key()
		life := time.Duration(rr.TTL) * time.Second
		if rr.TTL > uint32(MaxClaimTTL/time.Second) {
			life = MaxClaimTTL // the sender's TTL is its own to choose
		}
		s.hosts[host] = now.Add(life)
		as := addrs[host]
		if as == nil {
			as = s.seen[key].Addresses
		}
		if as == nil {
			as = []string{}
		}
		sort.Strings(as)
		s.remember(key, Seen{Name: rr.Name[0], Type: t, Host: rr.Target.String(), Port: int(rr.Port), Addresses: slices.Compact(as),
			Interface: p.If, Source: src.String(), LastSeen: now.UTC().Format(time.RFC3339),
			until: now.Add(life), hostKey: host})
	}
	return Out{Fam: p.Fam, If: d, Data: data}, true
}

// remember lists a service instance, within the bounds. A source at its own bound loses its oldest
// entry; a rule at its bound loses the oldest entry of the source holding the most, so a flood from
// one device is paid for by that device. A dropped entry takes its host with it unless another
// instance still uses the host.
func (s *ruleState) remember(key string, e Seen) {
	if _, have := s.seen[key]; !have {
		victim := ""
		if len(s.bySource[e.Source]) >= MaxSeenPerSource {
			victim = e.Source
		} else if len(s.seen) >= MaxSeenPerRule {
			for src, keys := range s.bySource {
				if victim == "" || len(keys) > len(s.bySource[victim]) || len(keys) == len(s.bySource[victim]) && src < victim {
					victim = src
				}
			}
		}
		if victim != "" {
			oldest, ok := "", false
			var ox Seen
			for k := range s.bySource[victim] {
				x := s.seen[k]
				if !ok || x.until.Before(ox.until) || x.until.Equal(ox.until) && x.LastSeen < ox.LastSeen {
					oldest, ox, ok = k, x, true
				}
			}
			if ok {
				s.forget(oldest)
			}
		}
	}
	// A replaced entry gives up its old host too, once no instance uses it: drop alone would leave
	// the host in the table until its TTL.
	if _, ok := s.seen[key]; ok {
		s.forget(key)
		s.hosts[e.hostKey] = e.until // forget took the host if it was the same one
	}
	s.seen[key] = e
	if s.bySource[e.Source] == nil {
		s.bySource[e.Source] = map[string]struct{}{}
	}
	s.bySource[e.Source][key] = struct{}{}
	s.hostRefs[e.hostKey]++
}

// drop removes an instance, keeping the per-source counts.
func (s *ruleState) drop(key string) {
	if e, ok := s.seen[key]; ok {
		delete(s.seen, key)
		delete(s.bySource[e.Source], key)
		if len(s.bySource[e.Source]) == 0 {
			delete(s.bySource, e.Source)
		}
		if s.hostRefs[e.hostKey]--; s.hostRefs[e.hostKey] <= 0 {
			delete(s.hostRefs, e.hostKey)
		}
	}
}

// forget drops an instance and, if no other instance uses its host, the host.
func (s *ruleState) forget(key string) {
	e, ok := s.seen[key]
	if !ok {
		return
	}
	s.drop(key)
	if s.hostRefs[e.hostKey] == 0 {
		delete(s.hosts, e.hostKey)
	}
}

// noteConflict lists a conflict, dropping the oldest at the bound.
func (s *ruleState) noteConflict(key string, c Conflict) {
	if _, have := s.conflicts[key]; !have && len(s.conflicts) >= MaxConflictsPerRule {
		oldest, ok := "", false
		for k, x := range s.conflicts {
			if !ok || x.at.Before(s.conflicts[oldest].at) {
				oldest, ok = k, true
			}
		}
		delete(s.conflicts, oldest)
	}
	s.conflicts[key] = c
}

// Tick sends what waited for a name check, once its wait is up.
func (c *Core) Tick(now time.Time) []Out {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Out
	var still []pending
	for _, pd := range c.pending {
		if now.Before(pd.due) {
			still = append(still, pd)
			continue
		}
		for _, s := range c.rules {
			if s.r.ID != pd.rule {
				continue
			}
			if o, ok := c.send(now, s, pd.pkt, c.filter(now, s, pd.msg), pd.dst); ok {
				out = append(out, o)
			}
		}
	}
	c.pending = still
	// What a rule saw runs out with its records, and old conflicts go.
	for _, s := range c.rules {
		for k, e := range s.seen {
			if !e.until.IsZero() && now.After(e.until) {
				s.forget(k)
			}
		}
		for k, until := range s.hosts {
			if now.After(until) {
				delete(s.hosts, k)
			}
		}
		for k, x := range s.conflicts {
			if now.Sub(x.at) > ConflictKeep {
				delete(s.conflicts, k)
			}
		}
	}
	// Old claims and checks go, so the maps don't grow without end.
	for i, m := range c.claims {
		for k, cl := range m {
			if now.After(cl.until) {
				delete(m, k)
				c.uncount(i, cl.by)
			}
		}
		if len(m) == 0 {
			delete(c.claims, i)
			delete(c.claimBy, i)
			delete(c.claimQ, i)
			delete(c.claimSrcQ, i)
		}
	}
	for i, m := range c.checked {
		for k, at := range m {
			if now.Sub(at) > CheckFor {
				delete(m, k)
				if by, ok := c.checkedBy[i][k]; ok {
					c.uncheck(i, by)
					delete(c.checkedBy[i], k)
				}
			}
		}
		if len(m) == 0 {
			delete(c.checked, i)
			delete(c.checkedBy, i)
			delete(c.checkedN, i)
			delete(c.checkedQ, i)
			delete(c.checkedSrcQ, i)
		}
	}
	return out
}

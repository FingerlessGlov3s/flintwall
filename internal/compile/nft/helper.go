package nft

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
	fw "flintwall.org/flintwall/internal/schema/firewall"
)

// HelperObj is one nft ct helper object a /firewall/helper row compiles to.
type HelperObj struct {
	Name, Body string
	Kernel     fw.KernelHelper
}

// HelperObjectsFor compiles one helper row: one object for each of the type's kernel helpers and
// protocols. Its name holds a hash of what it says, so a change is a new object, as for a timeout
// policy: nft's add of one that exists changes nothing, and one a rule names can't be deleted.
func HelperObjectsFor(r schema.Row) []HelperObj {
	var out []HelperObj
	for _, o := range fw.HelperObjects(r) {
		body := fmt.Sprintf("{ type %q protocol %s; l3proto %s; }", o.Kernel.Name, o.Kernel.Proto, o.L3)
		sum := sha256.Sum256([]byte(body))
		kn := strings.ToLower(strings.ReplaceAll(o.Kernel.Name, ".", ""))
		kn = strings.ReplaceAll(kn, "-", "")
		out = append(out, HelperObj{Name: "cth_" + r.Get("name").Str() + "_" + kn + "_" + o.Kernel.Proto + "_" + hex.EncodeToString(sum[:4]), Body: body, Kernel: o.Kernel})
	}
	return out
}

// helperObjects returns the objects a rule's helper compiles to, registering each. A name that's
// missing or disabled attaches nothing, which lint says.
func (c *compiler) helperObjects(name string) []HelperObj {
	if name == "" {
		return nil
	}
	h, ok := fw.HelperRow(c.c, name)
	if !ok || c.off(fw.HelperPath, h) || c.in.SkipHelpers[h.Get("type").Str()] {
		return nil
	}
	objs := HelperObjectsFor(h)
	for _, o := range objs {
		c.counters["ct-helper:"+o.Name] = true
		c.out.Helpers[o.Name] = o.Body
	}
	return objs
}

// helperStmts attach a rule's helper. The kernel only takes an object whose protocol is the
// connection's, and only on a connection not yet confirmed, so a rule of tcp and udp can name a
// type's objects for both, and each connection gets the one for its own protocol.
func helperStmts(objs []HelperObj) string {
	var b strings.Builder
	for _, o := range objs {
		fmt.Fprintf(&b, "ct helper set %q ", o.Name)
	}
	return b.String()
}

// helperNameSet is connection-type's set: every name the kernel gives what a type tracks.
func helperNameSet(types []schema.Value) string {
	var names []string
	for _, it := range types {
		if t, ok := fw.HelperTypeOf(it.Str()); ok {
			for _, n := range t.KernelNames() {
				if !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
		}
	}
	return quotedSet(names)
}

func quotedSet(names []string) string {
	q := make([]string, len(names))
	for i, n := range names {
		q[i] = strconv.Quote(n)
	}
	if len(q) == 1 {
		return q[0]
	}
	return "{ " + strings.Join(q, ", ") + " }"
}

// pairHelperNames is every kernel helper name the rules of a pair attach, sorted.
func (c *compiler) pairHelperNames(p fw.Pair) []string {
	var names []string
	for _, pl := range c.pairRules[p] {
		r := pl.row
		if fw.Get(&fw.Rule, r, "action").Str() != "accept" || fw.Get(&fw.Rule, r, "track").Str() == "no" {
			continue
		}
		h, ok := fw.HelperRow(c.c, r.Get("helper").Str())
		if !ok || c.off(fw.HelperPath, h) || c.in.SkipHelpers[h.Get("type").Str()] {
			continue
		}
		t, _ := fw.HelperTypeOf(h.Get("type").Str())
		for _, n := range t.KernelNames() {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	slices.Sort(names)
	return names
}

// helperRows let in what a helper expects when it goes the other way to its master, such as active
// FTP's data connection, or TFTP's answer from a new port (A-250). The kernel gives an expected
// connection its master's mark, so it carries the zones of the pair its master is pinned to, and
// neither pair's established row takes it: in this pair it's original with the reverse pair's
// zones, and its replies in the reverse pair are reply with this pair's. nft's ct helper reads the
// master's helper, so these take only what a helper of a type a rule attached let in, and only for a
// master in the reverse pair.
func (c *compiler) helperRows(p fw.Pair, ch *Chain) {
	pin := func(q fw.Pair) string {
		return fmt.Sprintf("ct mark & %s == %s", hex32(fw.CTZonesMask), hex32(c.pairMark(q)))
	}
	if names := c.pairHelperNames(p.Reverse()); len(names) > 0 {
		c.implicit(p, ch, fmt.Sprintf("ct direction original ct state { established, related } %s ct helper %s %s accept", pin(p.Reverse()), quotedSet(names), c.ctr(p, "helper-related")), "helper-related")
	}
	if names := c.pairHelperNames(p); len(names) > 0 {
		c.implicit(p, ch, fmt.Sprintf("ct direction reply ct state established %s ct helper %s %s accept", pin(p), quotedSet(names), c.ctr(p, "helper-related")), "helper-related")
	}
}

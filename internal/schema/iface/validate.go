package iface

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/curve25519"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// WGKey is a WireGuard public key: 32 bytes of base64.
var WGKey = schema.Matching(44, `^[A-Za-z0-9+/]{43}=$`, "must be a WireGuard key: 32 bytes of base64").WithSample("CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk=")

// wgKeyCheck refuses anything but 32 bytes of base64. A key typed wrongly must fail here,
// while the operator is looking at it.
func wgKeyCheck(plain []byte) error {
	k, err := base64.StdEncoding.DecodeString(string(plain))
	if err != nil || len(k) != 32 {
		return errors.New("must be a WireGuard key: 32 bytes of base64")
	}
	return nil
}

// wgGenerate makes a new key, clamped as WireGuard's own tools do.
func wgGenerate() ([]byte, error) {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return []byte(base64.StdEncoding.EncodeToString(k)), nil
}

// WGPublic gives a private key's public key, which reveals nothing about it, and is
// what a read returns in place of the value.
func WGPublic(plain []byte) string {
	k, err := base64.StdEncoding.DecodeString(string(plain))
	if err != nil || len(k) != 32 {
		return ""
	}
	pub, err := curve25519.X25519(k, curve25519.Basepoint)
	if err != nil {
		return ""
	}
	return base64.StdEncoding.EncodeToString(pub)
}

// Rows from any interface object that takes part in a stack. Names are what references
// use (A-27), so these are the names a row can refer to.
var interfacePaths = []string{Ethernet.Path, VLAN.Path, Bridge.Path, Bond.Path, Loopback.Path, Veth.Path, USBTether.Path, GRE.Path, IPIP.Path, SIT.Path, VXLAN.Path, WireGuard.Path}

// rowNames is every kernel name a row makes: a veth makes two.
func rowNames(path string, r schema.Row) []string {
	out := []string{RowName(path, r)}
	if path == Veth.Path {
		if p := r.Get("peer-name").Str(); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// RowName returns the kernel name a row of an interface object uses.
func RowName(path string, r schema.Row) string {
	if path == Ethernet.Path {
		if n := r.Get("name").Str(); n != "" {
			return n
		}
		return r.Get("default-name").Str()
	}
	return r.Get("name").Str()
}

// Lookup finds the row that defines an interface name, and its object path.
func Lookup(c *schema.Config, name string) (path string, row schema.Row, ok bool) {
	for _, p := range interfacePaths {
		for _, r := range c.Rows(p) {
			if slices.Contains(rowNames(p, r), name) {
				return p, r, true
			}
		}
	}
	return "", schema.Row{}, false
}

// Names returns every interface name the config defines, with the path defining it.
func Names(c *schema.Config) map[string]string {
	out := map[string]string{}
	for _, p := range interfacePaths {
		for _, r := range c.Rows(p) {
			for _, n := range rowNames(p, r) {
				out[n] = p
			}
		}
	}
	return out
}

// offloadNeeds refuses an offload on with one it needs off, which the kernel's netdev_fix_features
// turns off again without a word, so it could never be in the kernel as the row says.
func offloadNeeds(c *schema.RowCheck) {
	on := func(f string) bool { return c.Get(f).Str() == "yes" }
	off := func(f string) bool { return c.Get(f).Str() == "no" }
	for _, need := range []struct{ field, needs string }{{"tso", "sg"}, {"gso", "sg"}, {"tso", "tx-checksum"}} {
		if on(need.field) && off(need.needs) {
			c.Error("E-OFFLOAD-NEEDS", need.field, "needs-"+need.needs, need.field+" needs "+need.needs+", and the kernel turns it off while "+need.needs+" is off")
		}
	}
}

// validateTether refuses an NCM setting on a row that can never match an NCM device, as it could
// never take effect (A-3082).
func validateTether(c *schema.RowCheck) {
	if p := c.Get("protocol").Str(); p != "any" && p != "ncm" {
		for _, f := range []string{"ncm-rx-max", "ncm-tx-max", "ncm-tx-timer", "ncm-min-tx-packets", "ncm-ndp-to-end"} {
			if !c.Get(f).IsZero() {
				c.Error("E-TETHER-NCM", f, "ncm-only", f+" is for an NCM device, and protocol="+p+" never matches one")
			}
		}
	}
	if t := c.Get("ncm-tx-timer"); !t.IsZero() && t.Int() > 0 && t.Int() < 5 {
		c.Error("E-TETHER-NCM", "ncm-tx-timer", "timer-range", "the driver takes 0, or 5 microseconds and up")
	}
}

func validateVeth(c *schema.RowCheck) {
	offloadNeeds(c)
	name, peer := c.Row.Get("name").Str(), c.Row.Get("peer-name").Str()
	if name == peer {
		c.Error("E-VETH-PEER", "peer-name", "same-name", "the two ends need names of their own")
	}
	bridgeOf := map[string]string{}
	for _, r := range c.Config.Rows(BridgePort.Path) {
		if !r.Get("disabled").Bool() {
			bridgeOf[r.Get("interface").Str()] = r.Get("bridge").Str()
		}
	}
	if b := bridgeOf[name]; b != "" && b == bridgeOf[peer] {
		c.Warn("W-VETH-LOOP", "peer-name", "same-bridge", "both ends are ports of "+b+", which makes a loop")
	}
	if c.Get("disabled").Bool() {
		c.Warn("W-VETH-DOWN", "disabled", "peer-down", "both ends go down, so "+peer+" has no carrier, and nothing on it works")
	}
}

func strs(v schema.Value) []string {
	items := v.Items()
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Str()
	}
	return out
}

func validateEthernet(c *schema.RowCheck) {
	offloadNeeds(c)
	auto := c.Get("auto-negotiation").Bool()
	if auto {
		if !c.Row.Get("speed").IsZero() {
			c.Error("E-ETH-SPEED", "speed", "needs-no-autoneg", "speed only applies with auto-negotiation off")
		}
		if !c.Row.Get("duplex").IsZero() {
			c.Error("E-ETH-DUPLEX", "duplex", "needs-no-autoneg", "duplex only applies with auto-negotiation off")
		}
	} else {
		if !c.Row.Get("advertise").IsZero() {
			c.Error("E-ETH-ADV", "advertise", "needs-autoneg", "advertise only applies with auto-negotiation on")
		}
		c.Warn("W-ETH-FORCED", "auto-negotiation", "forced", "with a forced speed or duplex, the far end must be forced to match, or a duplex mismatch follows")
		if c.Get("speed").Str() == "1G" {
			c.Warn("W-ETH-1G", "speed", "forced-1g", "1000BASE-T needs negotiation, and some drivers won't take it forced")
		}
	}
	for _, name := range []string{"rx-flow-control", "tx-flow-control"} {
		if c.Get(name).Str() == "auto" && !auto {
			c.Error("E-ETH-PAUSE", name, "needs-autoneg", "auto needs auto-negotiation on")
		}
	}
	if c.Get("lro").Str() == "yes" {
		c.Warn("W-ETH-LRO", "lro", "lro-forwarding", "the kernel turns LRO off again on a forwarding box")
	}
	if wol := c.Row.Get("wol").Items(); len(wol) > 1 {
		for _, w := range wol {
			if w.Str() == "d" {
				c.Error("E-ETH-WOL", "wol", "d-alone", "d means no wake-up at all, so it can't go with other letters")
			}
		}
	}
	seen := map[string]bool{}
	for _, e := range c.Row.Get("rx-flow-hash").Items() {
		typ, _, _ := strings.Cut(e.Str(), "=")
		if seen[typ] {
			c.Error("E-ETH-FLOWHASH", "rx-flow-hash", "repeated-type", typ+" is given twice")
		}
		seen[typ] = true
	}
	seenFlag := map[string]bool{}
	for _, e := range c.Row.Get("priv-flags").Items() {
		name, _, _ := strings.Cut(e.Str(), "=")
		if seenFlag[name] {
			c.Error("E-ETH-PRIVFLAG", "priv-flags", "repeated-flag", name+" is given twice")
		}
		seenFlag[name] = true
	}
	if !c.Row.Get("rps-flow-count").IsZero() && c.Get("rps-flow-count").Int() > 0 && c.Get("rps-cpus").Str() == "0" {
		c.Warn("W-ETH-RFS", "rps-flow-count", "no-rps", "flow steering does nothing with rps-cpus 0")
	}
	mtu, l2 := c.Get("mtu").Int(), c.Get("l2mtu")
	if !l2.IsWord("auto") && l2.Int() > mtu && addressOn(c.Config, RowName(c.Object.Path, c.Row)) {
		c.Warn("W-ETH-L2MTU", "l2mtu", "l2mtu-with-address", "Linux has one device MTU, so IP on this port uses the larger value. A VLAN or PPP child is the place for an address")
	}
}

// addressOn reports whether /ip/address has a row on an interface.
func addressOn(c *schema.Config, name string) bool {
	for _, r := range ipfam.Addresses(c) {
		if r.Get("interface").Str() == name && !r.Get("disabled").Bool() {
			return true
		}
	}
	return false
}

func effectiveMTU(c *schema.Config, name string) (int64, bool) {
	return effectiveMTUSeen(c, name, map[string]bool{})
}

// effectiveMTUSeen carries the names already visited, so rows that name each other as their
// underlay answer "can't tell" and don't recurse without end. The loop itself is
// refused by stackLoops.
func effectiveMTUSeen(c *schema.Config, name string, seen map[string]bool) (int64, bool) {
	if seen[name] {
		return 0, false
	}
	seen[name] = true
	p, r, ok := Lookup(c, name)
	if !ok {
		return 0, false
	}
	switch p {
	case Ethernet.Path, VLAN.Path, Bridge.Path, Bond.Path, Loopback.Path, VXLAN.Path:
	default:
		return 0, false
	}
	v := r.Get("mtu")
	if p == VXLAN.Path && (v.IsZero() || v.IsWord("auto")) {
		// auto: the kernel's 1500, or what fits in the underlay.
		u := r.Get("interface").Str()
		if u == "" {
			return 1500, true
		}
		if m, ok := effectiveMTUSeen(c, u, seen); ok {
			return m - vxlanHead(r), true
		}
		return 0, false
	}
	if v.IsZero() {
		if p == Bridge.Path {
			return 0, false // auto: it follows its ports
		}
		m := int64(1500)
		if p == Ethernet.Path {
			if l2 := r.Get("l2mtu"); !l2.IsZero() && !l2.IsWord("auto") && l2.Int() > m {
				m = l2.Int()
			}
		}
		return m, true
	}
	if v.IsWord("auto") {
		return 0, false
	}
	m := v.Int()
	if p == Ethernet.Path {
		if l2 := r.Get("l2mtu"); !l2.IsZero() && !l2.IsWord("auto") && l2.Int() > m {
			m = l2.Int()
		}
	}
	return m, true
}

// portCalledHere answers the name an Ethernet row gives a port whose kernel name is kernelName (its
// default-name), when that name is not the kernel's own.
func portCalledHere(c *schema.Config, kernelName string) string {
	for _, r := range c.Rows(Ethernet.Path) {
		if r.Get("default-name").Str() == kernelName {
			if n := r.Get("name").Str(); n != "" && n != kernelName {
				return n
			}
		}
	}
	return ""
}

// disabledAbove names the first interface at or under which a VLAN is stacked whose row is disabled
// (a VLAN's own parent chain counts), or "".
func disabledAbove(c *schema.Config, name string) string {
	for depth := 0; depth < 16; depth++ {
		p, r, ok := Lookup(c, name)
		if !ok {
			return ""
		}
		if r.Get("disabled").Bool() {
			return name
		}
		if p != VLAN.Path {
			return ""
		}
		name = r.Get("parent").Str()
	}
	return ""
}

func validateVLAN(c *schema.RowCheck) {
	parent := c.Row.Get("parent").Str()
	if parent == "" {
		return
	}
	if m, ok := effectiveMTU(c.Config, parent); ok && c.Get("mtu").Int() > m {
		c.Error("E-VLAN-MTU", "mtu", "above-parent", fmt.Sprintf("above the parent's effective MTU of %d", m))
	}
	if p, _, ok := Lookup(c.Config, parent); ok && p != Ethernet.Path && p != Bond.Path && p != Bridge.Path && p != VLAN.Path && p != VXLAN.Path {
		c.Error("E-VLAN-PARENT", "parent", "not-ethernet", "the parent has to be Ethernet-type")
	} else if !ok && !c.Row.Get("disabled").Bool() {
		// A port with no row is never brought up, and the kernel refuses to raise a VLAN over a link
		// that is down, so this said only "network is down" at apply (A-3892). A VLAN that is itself
		// disabled is made nowhere, so it is not refused.
		if n := portCalledHere(c.Config, parent); n != "" {
			c.Error("E-VLAN-NOROW", "parent", "no-row", "the port "+parent+" is called "+n+" here: name "+n+" as the parent")
		} else {
			c.Error("E-VLAN-NOROW", "parent", "no-row", "no interface row brings "+parent+" up, so the VLAN can't come up on it: add an /interface/ethernet row with default-name "+parent+" (or the bond, bridge or VLAN row it is) first")
		}
	} else if ok && !c.Row.Get("disabled").Bool() && !c.Row.Get("loose-binding").Bool() {
		// The kernel does not raise a VLAN over a link that is down, so it is left down and status says
		// why; the commit stands (A-3946).
		if held := disabledAbove(c.Config, parent); held != "" {
			c.Warn("W-VLAN-PARENT-DOWN", "parent", "parent-disabled", "the parent "+held+" is disabled, so this VLAN is left down until it is enabled (a VLAN with loose-binding is not held)")
		}
	}
	if c.Get("mvrp").Bool() && c.Get("protocol").Str() == "802.1ad" {
		c.Warn("W-VLAN-MVRP", "mvrp", "802.1ad", "the kernel only registers 802.1Q VLANs, so this sends nothing")
	}
	if p, _, ok := Lookup(c.Config, parent); c.Get("bridge-binding").Bool() && (!ok || p != Bridge.Path) {
		c.Warn("W-VLAN-BINDING", "bridge-binding", "not-a-bridge", "this only does anything on a VLAN of a bridge")
	}
	for _, r := range c.Config.Rows(Bond.Path) {
		for _, m := range strs(r.Get("slaves")) {
			if m == parent {
				c.Error("E-VLAN-MEMBER", "parent", "bond-member", "the parent is a member of bond "+r.Get("name").Str()+": stack the VLAN on the bond")
			}
		}
	}
	for _, r := range c.Config.Rows(VLAN.Path) {
		if r.ID == c.Row.ID || r.Get("parent").Str() != parent {
			continue
		}
		if vlanProto(r) == vlanProto(c.Row) && r.Get("vlan-id") == c.Row.Get("vlan-id") {
			c.Error("E-VLAN-DUP", "vlan-id", "duplicate", "this parent already has this VLAN, on "+r.Get("name").Str())
		}
	}
	if c.Row.Get("vlan-id").Int() == 1 {
		c.Warn("W-VLAN-1", "vlan-id", "vlan-1", "VLAN 1 is often a peer's native VLAN, where tagging may not behave as intended")
	}
	if up, _, ok := Lookup(c.Config, parent); ok && up == VLAN.Path {
		c.Warn("W-VLAN-QINQ", "parent", "stacked", "stacking VLANs needs the room for both tags on the parent")
	}
}

func vlanProto(r schema.Row) string {
	if p := r.Get("protocol").Str(); p != "" {
		return p
	}
	return "802.1Q"
}

func dur(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

func validateBridge(c *schema.RowCheck) {
	if c.Get("group-fwd-mask").Int()&0x7 != 0 {
		c.Error("E-BR-FWDMASK", "group-fwd-mask", "restricted", "the kernel won't forward STP, pause or LACP frames, bits 0 to 2")
	}
	if c.Get("mcast-vlan-snooping").Bool() && !c.Get("vlan-filtering").Bool() {
		c.Error("E-BR-VLANSNOOP", "mcast-vlan-snooping", "needs-filtering", "per-VLAN snooping needs vlan-filtering on")
	}
	if c.Get("query-response-interval").Str() != "" && dur(c.Get("query-response-interval")) >= dur(c.Get("query-interval")) {
		c.Error("E-BR-QUERY", "query-response-interval", "below-query-interval", "query-response-interval has to be shorter than query-interval")
	}
	switch c.Get("protocol-mode").Str() {
	case "rstp", "mstp":
		c.Error("E-BR-RSTP", "protocol-mode", "no-daemon", "rstp and mstp need a daemon that isn't packaged, and the kernel only does plain STP")
	case "stp":
		fd, hello, age := dur(c.Get("forward-delay")), dur(c.Get("hello-time")), dur(c.Get("max-message-age"))
		if 2*(fd-time.Second) < age {
			c.Error("E-BR-TIMERS", "forward-delay", "stp-timers", "2 x (forward-delay - 1s) must not be below max-message-age")
		}
		if age < 2*(hello+time.Second) {
			c.Error("E-BR-TIMERS", "max-message-age", "stp-timers", "max-message-age must not be below 2 x (hello-time + 1s)")
		}
		if c.Get("priority").Int()%4096 != 0 {
			c.Warn("W-BR-PRIO", "priority", "stp-priority", "standard STP peers may not accept a priority that isn't a multiple of 4096")
		}
	case "none":
		n := 0
		for _, r := range c.Config.Rows(BridgePort.Path) {
			if r.Get("bridge") == c.Row.Get("name") && !r.Get("disabled").Bool() {
				n++
			}
		}
		if n >= 2 {
			c.Warn("W-BR-LOOP", "protocol-mode", "no-stp", "with no spanning tree, a cabling loop between these ports won't be caught")
		}
	}
	if !c.Get("auto-mac").Bool() && c.Row.Get("admin-mac").IsZero() {
		c.Error("E-BR-MAC", "admin-mac", "required", "auto-mac off needs an admin-mac")
	}
	if c.Get("igmp-snooping").Bool() {
		c.Warn("W-BR-SNOOP", "igmp-snooping", "no-querier", "with no querier on the segment, multicast stops after the membership timeout")
	}
	if !c.Get("mtu").IsWord("auto") {
		for _, r := range c.Config.Rows(BridgePort.Path) {
			if r.Get("bridge") != c.Row.Get("name") {
				continue
			}
			if m, ok := effectiveMTU(c.Config, r.Get("interface").Str()); ok && m < c.Get("mtu").Int() {
				c.Warn("W-BR-MTU", "mtu", "above-port", "above the MTU of port "+r.Get("interface").Str()+", so larger frames are dropped there")
			}
		}
	}
	if c.Get("vlan-filtering").Bool() {
		for _, r := range c.Config.Rows(BridgePort.Path) {
			if r.Get("bridge") == c.Row.Get("name") && !r.Get("disabled").Bool() &&
				r.Get("frame-types").Str() == "admit-only-vlan-tagged" && !inVLANTable(c.Config, c.Row.Get("name").Str(), r.Get("interface").Str()) {
				c.Error("E-BR-EMPTY", "vlan-filtering", "port-no-vlan", "port "+r.Get("interface").Str()+" has no VLAN entry and no pvid, so it would silently carry nothing")
			}
		}
	}
}

func inVLANTable(c *schema.Config, bridge, port string) bool {
	for _, r := range c.Rows(BridgeVLAN.Path) {
		if r.Get("bridge").Str() != bridge || r.Get("disabled").Bool() {
			continue
		}
		for _, list := range []string{"tagged", "untagged"} {
			for _, p := range strs(r.Get(list)) {
				if p == port {
					return true
				}
			}
		}
	}
	return false
}

func validateBridgePort(c *schema.RowCheck) {
	in := c.Row.Get("interface").Str()
	if in == "lo" {
		c.Error("E-PORT-LO", "interface", "loopback", "a loopback device can't be a bridge port")
	}
	p, _, ok := Lookup(c.Config, in)
	if ok && p == Bridge.Path {
		c.Error("E-PORT-BRIDGE", "interface", "bridge-in-bridge", "a bridge can't be a port of a bridge")
	}
	if ok && (p == Loopback.Path || p == GRE.Path || p == IPIP.Path || p == SIT.Path || p == WireGuard.Path) {
		c.Error("E-PORT-TYPE", "interface", "not-ethernet", "a bridge port has to be Ethernet-type, with a MAC address")
	}
	for _, r := range c.Config.Rows(Bond.Path) {
		for _, m := range strs(r.Get("slaves")) {
			if m == in {
				c.Error("E-PORT-MASTER", "interface", "has-master", "this is a member of bond "+r.Get("name").Str())
			}
		}
	}
	if c.Get("priority").Int()%16 != 0 {
		c.Error("E-PORT-PRIO", "priority", "step-16", "must be a multiple of 16")
	}
	if c.Get("group-fwd-mask").Int()&0x2 != 0 {
		c.Error("E-PORT-FWDMASK", "group-fwd-mask", "restricted", "the kernel won't forward pause frames, bit 1")
	}
	if c.Get("mab").Bool() && (!c.Get("locked").Bool() || !c.Get("learn").Bool()) {
		c.Error("E-PORT-MAB", "mab", "needs-locked", "mab needs locked and learn on")
	}
	if b := c.Row.Get("backup-port").Str(); b != "" {
		same := false
		for _, r := range c.Config.Rows(BridgePort.Path) {
			if r.Get("interface").Str() == b && r.Get("bridge") == c.Row.Get("bridge") {
				same = true
			}
		}
		switch {
		case b == in:
			c.Error("E-PORT-BACKUP", "backup-port", "itself", "a port can't be its own backup")
		case !same:
			c.Error("E-PORT-BACKUP", "backup-port", "not-a-port", "the backup has to be a port of the same bridge")
		}
	}
	if addressOn(c.Config, in) {
		c.Warn("W-PORT-ADDR", "interface", "port-address", "this interface has an address, which stops working once it's a port. Move it to the bridge")
	}
	if !c.Get("unknown-unicast-flood").Bool() {
		c.Warn("W-PORT-FLOOD", "unknown-unicast-flood", "no-flood", "on the only path to a host, this can blackhole it until it's learned")
	}
}

func validateBridgeVLAN(c *schema.RowCheck) {
	bridge := c.Row.Get("bridge").Str()
	snooping := false
	for _, r := range c.Config.Rows(Bridge.Path) {
		if r.Get("name").Str() == bridge && r.Get("mcast-vlan-snooping").Bool() {
			snooping = true
		}
	}
	for _, f := range []string{"mcast-snooping", "mcast-querier", "mcast-igmp-version", "mcast-mld-version"} {
		if !c.Row.Get(f).IsZero() && !snooping {
			c.Error("E-BRV-SNOOP", f, "needs-vlan-snooping", "this needs mcast-vlan-snooping on the bridge, or it's never written")
		}
	}
	ports := map[string]bool{bridge: true}
	for _, r := range c.Config.Rows(BridgePort.Path) {
		if r.Get("bridge").Str() == bridge {
			ports[r.Get("interface").Str()] = true
		}
	}
	seen := map[string]bool{}
	for _, list := range []string{"tagged", "untagged"} {
		for _, p := range strs(c.Row.Get(list)) {
			if !ports[p] {
				c.Error("E-BRV-PORT", list, "not-a-port", p+" is not a port of this bridge, and is not the bridge itself")
			}
			if seen[p] {
				c.Error("E-BRV-BOTH", list, "both", p+" is both tagged and untagged")
			}
			seen[p] = true
		}
	}
	ranges := strs(c.Row.Get("vlan-ids"))
	for _, s := range ranges {
		if _, _, err := ParseVLANRange(s); err != nil {
			c.Error("E-BRV-RANGE", "vlan-ids", "range", err.Error())
		}
	}
	if _, r, ok := Lookup(c.Config, bridge); ok && !r.Get("vlan-filtering").Bool() {
		c.Warn("W-BRV-OFF", "bridge", "filtering-off", "vlan-filtering is off on this bridge, so this table has no effect until it's on")
	}
}

// ParseVLANRange reads 10 or 20-29.
func ParseVLANRange(s string) (lo, hi int, err error) {
	a, b, isRange := strings.Cut(s, "-")
	lo, err1 := strconv.Atoi(a)
	hi = lo
	var err2 error
	if isRange {
		hi, err2 = strconv.Atoi(b)
	}
	if err1 != nil || err2 != nil || lo < 1 || hi > 4094 || lo > hi {
		return 0, 0, errors.New("VLAN ids must be between 1 and 4094, lowest first")
	}
	return lo, hi, nil
}

func validateBond(c *schema.RowCheck) {
	mode := c.Row.Get("mode").Str()
	lacp := mode == "802.3ad"
	tlb := mode == "balance-tlb" || mode == "balance-alb"
	active := mode == "active-backup" || tlb
	set := func(name string) bool { return !c.Row.Get(name).IsZero() }
	if !lacp {
		for _, n := range []string{"lacp-rate", "lacp-mode", "ad-select", "lacp-system-id", "lacp-system-priority", "lacp-strict", "member-actor-port-prio", "lacp-user-key", "coupled-control", "broadcast-neighbor"} {
			if set(n) {
				c.Error("E-BOND-LACP", n, "needs-802.3ad", "this only applies in mode 802.3ad")
			}
		}
	}
	if !active && (set("primary") || set("member-prio")) {
		name := "primary"
		if !set("primary") {
			name = "member-prio"
		}
		c.Error("E-BOND-PRIMARY", name, "needs-active-mode", "this only applies in active-backup, balance-tlb and balance-alb")
	}
	if mode != "balance-rr" && set("packets-per-slave") {
		c.Error("E-BOND-PPS", "packets-per-slave", "needs-rr", "this only applies in balance-rr")
	}
	if !tlb && (set("tlb-dynamic-lb") || set("lp-interval")) {
		name := "tlb-dynamic-lb"
		if !set(name) {
			name = "lp-interval"
		}
		c.Error("E-BOND-TLB", name, "needs-tlb", "this only applies in balance-tlb and balance-alb")
	}
	if c.Get("lacp-strict").Bool() {
		c.Error("E-KERNEL", "lacp-strict", "no-kernel-support", "linux-lts 6.18 has no such option, so it can't be honoured")
	}
	members := strs(c.Row.Get("slaves"))
	if p := c.Row.Get("primary").Str(); p != "" && !containsStr(members, p) {
		c.Error("E-BOND-PRIMARY", "primary", "not-a-member", "primary has to be one of the members")
	}
	if set("mac-address") && mode == "active-backup" && c.Get("fail-over-mac").Str() != "none" {
		c.Error("E-BOND-MAC", "mac-address", "fail-over-mac", "with fail-over-mac on, the kernel does nothing with this")
	}
	mon := c.Get("link-monitoring").Str()
	if mon != "mii" && set("peer-notif-delay") {
		c.Error("E-BOND-DELAY", "peer-notif-delay", "needs-miimon", "the kernel refuses this without miimon")
	}
	arpSet := dur(c.Get("arp-interval")) > 0
	if (lacp || tlb) && (arpSet || mon == "arp" || set("arp-ip-targets") || set("ns-ip6-targets") || set("arp-validate") || set("arp-missed-max")) {
		c.Error("E-BOND-ARP", "arp-interval", "no-arp-in-mode", "ARP monitoring doesn't work in 802.3ad, balance-tlb or balance-alb")
	}
	if mon == "arp" || arpSet {
		if len(c.Row.Get("arp-ip-targets").Items()) == 0 && len(c.Row.Get("ns-ip6-targets").Items()) == 0 {
			c.Error("E-BOND-ARP", "arp-ip-targets", "no-target", "ARP monitoring needs a target")
		}
		if !arpSet {
			c.Error("E-BOND-ARP", "arp-interval", "no-interval", "link-monitoring=arp needs arp-interval")
		}
		if set("miimon") && dur(c.Row.Get("miimon")) > 0 {
			c.Error("E-BOND-MON", "miimon", "both", "miimon and arp-interval can't both be on: the kernel would turn one off")
		}
		if set("up-delay") || set("down-delay") {
			c.Warn("W-BOND-DELAY", "up-delay", "delay-needs-mii", "up-delay and down-delay need miimon")
		}
	}
	if arpSet && mon != "arp" {
		c.Error("E-BOND-MON", "link-monitoring", "both", "arp-interval needs link-monitoring=arp")
	}
	if mon == "mii" && dur(c.Get("miimon")) == 0 {
		c.Warn("W-BOND-MON", "miimon", "no-monitor", "link-monitoring=mii with miimon 0s watches nothing, so a dead member stays in use. Set miimon, or choose arp or none on purpose")
	}
	if mon == "none" {
		for _, n := range []string{"miimon", "up-delay", "down-delay"} {
			if dur(c.Row.Get(n)) > 0 {
				c.Error("E-BOND-DELAY", n, "none-ignores", "link-monitoring=none writes miimon 0, so this does nothing. Remove it, or turn monitoring on")
			}
		}
	}
	if mon == "mii" {
		mi := dur(c.Get("miimon"))
		for _, n := range []string{"up-delay", "down-delay"} {
			if d := dur(c.Get(n)); mi > 0 && d%mi != 0 {
				c.Warn("W-BOND-DELAY", n, "not-multiple", "not a multiple of miimon, so the kernel rounds it down")
			}
		}
	}
	if int(c.Get("min-links").Int()) > len(members) {
		c.Error("E-BOND-MIN", "min-links", "above-members", "min-links is above the member count")
	}
	for _, m := range members {
		if addressOn(c.Config, m) {
			c.Warn("W-BOND-ADDR", "slaves", "member-address", "member "+m+" has an address of its own")
		}
		for _, r := range c.Config.Rows(Bond.Path) {
			if r.ID != c.Row.ID && containsStr(strs(r.Get("slaves")), m) {
				c.Error("E-BOND-MEMBER", "slaves", "has-master", m+" is already a member of bond "+r.Get("name").Str())
			}
		}
		for _, r := range c.Config.Rows(VLAN.Path) {
			if r.Get("parent").Str() == m {
				c.Error("E-BOND-MEMBER", "slaves", "has-vlans", m+" has VLAN children, which belong on the bond")
			}
		}
		if p, _, ok := Lookup(c.Config, m); ok && p != Ethernet.Path {
			c.Error("E-BOND-MEMBER", "slaves", "not-ethernet", m+" isn't an Ethernet port")
		}
	}
	if mode == "balance-rr" {
		c.Warn("W-BOND-RR", "mode", "reorder", "balance-rr reorders packets across links")
	}
	if lacp {
		if c.Get("xmit-hash-policy").Str() == "layer2" {
			c.Warn("W-BOND-HASH", "xmit-hash-policy", "routed-trunk", "a router talking to one peer MAC puts nearly everything on one link with layer2, so use layer2+3 or layer3+4 on a routed trunk")
		}
		if len(members) == 1 {
			c.Warn("W-BOND-ONE", "slaves", "single-member", "this works, but gives no redundancy")
		}
	}
	for _, list := range []string{"member-prio", "member-actor-port-prio", "member-queue-id"} {
		for _, kv := range strs(c.Row.Get(list)) {
			m, _, _ := strings.Cut(kv, "=")
			if !containsStr(members, m) {
				c.Error("E-BOND-PRIO", list, "not-a-member", m+" isn't a member of this bond")
			}
		}
	}
}

func containsStr(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func family(s string) int {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return 0 // a hostname: its family isn't known yet
	}
	if a.Is4() {
		return 4
	}
	return 6
}

func validateGRE(c *schema.RowCheck) {
	localAddressWarn(c)
	l, r := family(c.Row.Get("local-address").Str()), family(c.Row.Get("remote-address").Str())
	if l != 0 && r != 0 && l != r {
		c.Error("E-TUN-FAMILY", "local-address", "family", "the local and remote addresses differ in family")
	}
	if !c.Get("dont-fragment").Bool() && c.Get("ttl").Int() != 0 {
		c.Error("E-TUN-DF", "dont-fragment", "df-ttl", "the kernel refuses dont-fragment off with a fixed ttl")
	}
	if c.Get("ignore-df").Bool() && c.Get("dont-fragment").Bool() {
		c.Error("E-TUN-DF", "ignore-df", "df-ignore", "the kernel refuses ignore-df with path MTU discovery on, so this needs dont-fragment off")
	}
	// The kernel's ip6gre with no local address takes packets in and sends none: every packet out is
	// a transmit error (GRE6-LOCAL-1, A-1740). A hostname is checked when it resolves, in netdev.
	if r == 6 && l == 0 && c.Row.Get("local-address").IsZero() {
		c.Error("E-GRE-V6LOCAL", "local-address", "ipv6-needs-local", "a GRE tunnel to an IPv6 address sends nothing without a local-address. Set local-address to one of this box's IPv6 addresses")
	}
	if l == 6 || r == 6 {
		for _, n := range []string{"ignore-df"} {
			if !c.Row.Get(n).IsZero() {
				c.Error("E-GRE-V6", n, "ipv4-only", "this only applies with an IPv4 outer header")
			}
		}
	}
	for _, o := range c.Config.Rows(GRE.Path) {
		if o.ID != c.Row.ID && o.Get("local-address") == c.Row.Get("local-address") && o.Get("remote-address") == c.Row.Get("remote-address") && o.Get("key") == c.Row.Get("key") {
			c.Error("E-GRE-DUP", "remote-address", "duplicate", "tunnel "+o.Get("name").Str()+" has the same local, remote and key, and the kernel couldn't tell them apart")
		}
	}
}

func validateIPTunnel(c *schema.RowCheck) {
	localAddressWarn(c)
	df := c.Get("dont-fragment")
	off := df.Str() == "no" || df.String() == "false"
	if off && c.Get("ttl").Int() != 0 {
		c.Error("E-TUN-DF", "dont-fragment", "df-ttl", "the kernel refuses dont-fragment off with a fixed ttl")
	}
}

// vxlanHead is what a VXLAN segment's outer headers take: 50 bytes on IPv4 and 70 on IPv6.
func vxlanHead(r schema.Row) int64 {
	if family(r.Get("local-address").Str()) == 6 || family(r.Get("group").Str()) == 6 {
		return 70
	}
	return 50
}

func validateVXLAN(c *schema.RowCheck) {
	v6 := family(c.Row.Get("local-address").Str()) == 6 || family(c.Row.Get("group").Str()) == 6
	for _, v := range strs(c.Row.Get("vtep")) {
		v6 = v6 || family(v) == 6
	}
	for _, f := range []string{"flowlabel", "udp6-zero-checksum-tx", "udp6-zero-checksum-rx"} {
		if v := c.Row.Get(f); !v6 && !v.IsZero() && v.String() != "0" && v.String() != "false" {
			c.Error("E-VX-V6", f, "ipv6-only", "this is about an IPv6 outer header, and this segment's is IPv4")
		}
	}
	if i := c.Row.Get("interface").Str(); i != "" {
		if m, ok := effectiveMTU(c.Config, i); ok {
			if v := c.Row.Get("mtu"); !v.IsZero() && !v.IsWord("auto") && v.Int()+vxlanHead(c.Row) > m {
				c.Warn("W-VX-MTU", "mtu", "above-underlay", "this and its overhead don't fit the underlay's MTU")
			}
		}
	}
	group := c.Row.Get("group").Str()
	vteps := strs(c.Row.Get("vtep"))
	if group != "" && len(vteps) > 0 {
		c.Error("E-VX-GROUP", "group", "group-and-vtep", "group and vtep can't both be set")
	}
	if group != "" {
		if c.Row.Get("interface").IsZero() {
			c.Error("E-VX-GROUP", "group", "needs-interface", "a multicast group needs an interface")
		}
		if a, err := netip.ParseAddr(group); err != nil || !a.IsMulticast() {
			c.Error("E-VX-GROUP", "group", "not-multicast", "must be a multicast address")
		}
	}
	lf := family(c.Row.Get("local-address").Str())
	// The kernel takes the outer family from the local address or the group, so a segment of IPv6
	// vteps alone can't be created (A-3072). A hostname is checked when it resolves, in netdev.
	if lf == 0 && group == "" && c.Row.Get("local-address").IsZero() {
		for _, v := range vteps {
			if family(v) == 6 {
				c.Error("E-VX-V6LOCAL", "local-address", "ipv6-needs-local", "a VXLAN segment to IPv6 vteps can't be created without a local-address. Set local-address to one of this box's IPv6 addresses")
				break
			}
		}
	}
	for _, v := range vteps {
		if lf != 0 && family(v) != lf {
			c.Error("E-VX-FAMILY", "vtep", "family", "vtep addresses have to match local-address's family")
		}
	}
	for _, o := range c.Config.Rows(VXLAN.Path) {
		if o.ID != c.Row.ID && o.Get("vni") == c.Row.Get("vni") && o.Get("port") == c.Row.Get("port") && o.Get("local-address") == c.Row.Get("local-address") {
			c.Error("E-VX-DUP", "vni", "duplicate", "tunnel "+o.Get("name").Str()+" has the same vni, port and local address")
		}
	}
	if group == "" && len(vteps) == 0 && !c.Get("learning").Bool() {
		c.Warn("W-VX-ALONE", "vtep", "unreachable", "no group, no vtep and no learning: this interface can't reach anyone")
	}
	if rng := c.Row.Get("src-port-range").Items(); len(rng) == 2 && rng[0].Int() > rng[1].Int() {
		c.Error("E-VX-PORTS", "src-port-range", "order", "the lowest port goes first")
	}
}

func validateWireGuard(c *schema.RowCheck) {
	p := c.Get("listen-port")
	if p.IsWord("auto") {
		return
	}
	for _, o := range c.Config.Rows(WireGuard.Path) {
		if o.ID != c.Row.ID && o.Get("listen-port") == p {
			c.Error("E-WG-PORT", "listen-port", "duplicate", "tunnel "+o.Get("name").Str()+" already uses this port")
		}
	}
}

func validatePeer(c *schema.RowCheck) {
	tunnel := c.Row.Get("interface")
	if !c.Row.Get("endpoint-address").IsZero() && c.Row.Get("endpoint-port").IsZero() {
		c.Error("E-WG-EP", "endpoint-port", "required", "endpoint-address needs endpoint-port")
	}
	if c.Get("responder").Bool() && !c.Row.Get("endpoint-address").IsZero() {
		c.Warn("W-WG-RESP", "responder", "endpoint-unused", "a responder's endpoint is stored and not programmed")
	}
	if s := c.Row.Get("endpoint-stale-after"); !s.IsZero() && dur(s) < 135*time.Second {
		c.Warn("W-WG-STALE", "endpoint-stale-after", "under-rekey", "a handshake only renews about every 2 minutes, so a working tunnel can look stale under this, and a roamed endpoint could be overwritten by what DNS says")
	}
	mine := map[string]bool{}
	allowed := parsePrefixes(strs(c.Row.Get("allowed-address")))
	for _, s := range strs(c.Row.Get("allowed-address")) {
		mine[s] = true
	}
	if len(allowed) == 0 {
		c.Warn("W-WG-EMPTY", "allowed-address", "empty", "valid, but this peer can't carry any traffic")
	}
	for _, o := range peersByTunnel(c.Config)[tunnel] {
		if o.id == c.Row.ID {
			continue
		}
		if o.key == c.Row.Get("public-key") {
			c.Error("E-WG-DUP", "public-key", "duplicate", "another peer on this tunnel has this key")
		}
		for _, s := range o.addrs {
			if mine[s] {
				c.Error("E-WG-ALLOWED", "allowed-address", "duplicate", s+" is on another peer of this tunnel, and the kernel would silently move it to whichever was written last")
			}
		}
		for _, a := range o.prefixes {
			for _, b := range allowed {
				if a != b && a.Overlaps(b) {
					c.Warn("W-WG-OVERLAP", "allowed-address", "overlap", "this nests with another peer's prefix. The kernel uses longest match, but it's often a mistake")
				}
			}
		}
	}
}

// peer is a WireGuard peer row as validatePeer compares it, read once.
type peer struct {
	id       string
	key      schema.Value
	addrs    []string
	prefixes []netip.Prefix
}

type peersKey struct{}

// peersByTunnel is every peer row, read and parsed once per config and grouped by tunnel in Rows
// order, so each peer is compared with its tunnel's others without reading them again.
// Shared: never change it.
func peersByTunnel(c *schema.Config) map[schema.Value][]peer {
	return schema.Derived(c, peersKey{}, func(c *schema.Config) map[schema.Value][]peer {
		out := map[schema.Value][]peer{}
		for _, o := range c.Rows(WireGuardPeer.Path) {
			addrs := strs(o.Get("allowed-address"))
			t := o.Get("interface")
			out[t] = append(out[t], peer{id: o.ID, key: o.Get("public-key"), addrs: addrs, prefixes: parsePrefixes(addrs)})
		}
		return out
	})
}

func parsePrefixes(in []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// clientPaths are the PPP client objects, whose rows make an interface of their own name. They are not in
// interfacePaths, which is what other checks compare a new name with, but zones, DHCP servers, HA and QoS
// rows name them all the same (A-3945).
var clientPaths = []string{"/interface/pppoe-client", "/interface/l2tp-client"}

// namesWithClients is Names and the interfaces the PPP clients make.
func namesWithClients(c *schema.Config) map[string]string {
	out := Names(c)
	for _, p := range clientPaths {
		for _, r := range c.Rows(p) {
			if n := r.Get("name").Str(); n != "" {
				out[n] = p
			}
		}
	}
	return out
}

// Lint is what no single row can check. An interface name is how other rows refer to an
// interface (A-27), so removing or renaming one that something still uses is refused,
// listing what does: the same promise a stored reference gets (R-02).
func Lint(c *schema.LintCheck) {
	names := namesWithClients(c.Config)
	seen := map[string]string{}
	for _, p := range interfacePaths {
		for _, r := range c.Config.Rows(p) {
			for i, n := range rowNames(p, r) {
				field := "name"
				if i > 0 {
					field = "peer-name"
				}
				if n == "lo" {
					c.Error(schema.Problem{Code: "E-IF-RESERVED", Path: p, ID: r.ID, Field: field, Rule: "kernel-name",
						Message: "lo is the kernel's own loopback and isn't managed here"})
				} else if kernelNames[n] {
					c.Error(schema.Problem{Code: "E-IF-RESERVED", Path: p, ID: r.ID, Field: field, Rule: "kernel-name",
						Message: "the kernel makes a device of this name by itself, when its tunnel module loads, and it can't be configured"})
				}
				if sparePortName.MatchString(n) && (p != Ethernet.Path || r.Get("name").Str() != "" || i > 0) {
					c.Error(schema.Problem{Code: "E-IF-RESERVED", Path: p, ID: r.ID, Field: field, Rule: "spare-name",
						Message: "fwp followed by a number is the name a port with no row is given while it is moved aside (and the default-name it is known by): pick another name"})
				}
				if vmacName.MatchString(n) {
					// keepalived's name for a virtual MAC's macvlan (A-3178). A warning, not an error, as a
					// stored config may hold the name; the firewall never takes the row for a macvlan.
					c.Warn(schema.Problem{Code: "W-IF-VMAC", Path: p, ID: r.ID, Field: field, Rule: "vmac-name",
						Message: n + " is the name a VRRP instance's virtual MAC gets (fwv<virtual-router-id>-4 or -6): with use-vmac on such an instance it can't be made. Pick another name"})
				}
				if first, dup := seen[n]; dup {
					c.Error(schema.Problem{Code: "E-IF-NAME", Path: p, ID: r.ID, Field: field, Rule: "unique",
						Message: "this name is already used by " + first})
				}
				seen[n] = p
			}
		}
	}
	stackLoops(c)
	if c.Previous == nil {
		return
	}
	autoKept(c)
	prev := namesWithClients(c.Previous)
	for _, ref := range interfaceRefs(c.Config) {
		if _, ok := names[ref.name]; ok {
			continue
		}
		if p, was := prev[ref.name]; was {
			c.Error(schema.Problem{Code: "E-IF-REF", Path: ref.path, ID: ref.id, Field: ref.field, Rule: "reference",
				Message: "this names " + ref.name + ", which " + p + " no longer defines. Change this first, or in the same commit"})
		}
	}
}

// ringEdges are the fields that put one interface on another, for the ring check. A bond's members
// and a bridge's ports are one level (a port names a bridge, a bridge names no port) and can't loop
// through names. A PPPoE client's port and an L2TP client's underlay interface are covered though
// neither can be named as an underlay in the schema today, nor can WireGuard, which has no field
// that names an interface: a later change that lets one be named can't open a ring (NETDEV-RINGS-1).
// TestRingEdgesCoverEveryUnderlayField fails on a field of this kind that is not listed.
var ringEdges = []struct{ path, field string }{
	{"/interface/vlan", "parent"},
	{"/interface/gre", "interface"}, {"/interface/ipip", "interface"}, {"/interface/sit", "interface"}, {"/interface/vxlan", "interface"},
	{"/interface/pppoe-client", "interface"}, {"/interface/l2tp-client", "underlay-interface"},
}

// stackLoops refuses an interface that sits on itself, directly or through others: a VLAN's
// parent, or the interface a tunnel or VXLAN segment is bound to. The kernel can't make such a
// ring, and a walk down it would never end. Every row on the ring is named.
func stackLoops(c *schema.LintCheck) {
	type edge struct{ path, id, field, next string }
	below := map[string]edge{}
	add := func(path, field string) {
		for _, r := range c.Config.Rows(path) {
			if n, u := RowName(path, r), r.Get(field).Str(); n != "" && u != "" {
				below[n] = edge{path, r.ID, field, u}
			}
		}
	}
	for _, e := range ringEdges {
		add(e.path, e.field)
	}
	for n, e := range below {
		for at, steps := e.next, 0; steps <= len(below); steps++ {
			if at == n {
				c.Error(schema.Problem{Code: "E-IF-LOOP", Path: e.path, ID: e.id, Field: e.field, Rule: "stack-loop",
					Message: "this interface sits on " + e.next + ", which sits on it again. Stacked interfaces have to end at a real one"})
				break
			}
			nx, ok := below[at]
			if !ok {
				break
			}
			at = nx.next
		}
	}
}

type ifRef struct{ path, id, field, name string }

// NameRole says what a field of type schema.IfName does with an interface name.
type NameRole int

const (
	// NameDefines makes the interface: its own name.
	NameDefines NameRole = iota
	// NameChecked refers to an interface, and E-IF-REF refuses a commit that removes or renames the
	// interface while the row still names it.
	NameChecked
	// NameElsewhere refers to an interface and is left to its own package's checks: E-IF-REF does not
	// look at it.
	NameElsewhere
)

// NameField is one field that holds an interface name.
type NameField struct {
	Path, Field string
	Role        NameRole
	// Many is a list of names.
	Many bool
}

// NameFields is every field of type IfName in the schema, and what each does. The reference check
// reads it, and a test in package all fails on a field of that type that is not here, so a new one is
// decided on when it is added.
var NameFields = []NameField{
	{Path: "/interface/bond", Field: "name"}, {Path: "/interface/bridge", Field: "name"}, {Path: "/interface/ethernet", Field: "name"},
	{Path: "/interface/ethernet", Field: "default-name"}, {Path: "/interface/gre", Field: "name"}, {Path: "/interface/ipip", Field: "name"},
	{Path: "/interface/l2tp-client", Field: "name"}, {Path: "/interface/loopback", Field: "name"}, {Path: "/interface/pppoe-client", Field: "name"},
	{Path: "/interface/sit", Field: "name"}, {Path: "/interface/usb-tether", Field: "name"}, {Path: "/interface/veth", Field: "name"},
	{Path: "/interface/veth", Field: "peer-name"}, {Path: "/interface/vlan", Field: "name"}, {Path: "/interface/vxlan", Field: "name"},
	{Path: "/interface/wireguard", Field: "name"},

	{Path: "/interface/vlan", Field: "parent", Role: NameChecked},
	{Path: "/interface/bridge/port", Field: "interface", Role: NameChecked},
	{Path: "/interface/bridge/port", Field: "bridge", Role: NameChecked},
	{Path: "/interface/bridge/vlan", Field: "bridge", Role: NameChecked},
	{Path: "/interface/bridge/vlan", Field: "tagged", Role: NameChecked, Many: true},
	{Path: "/interface/bridge/vlan", Field: "untagged", Role: NameChecked, Many: true},
	{Path: "/interface/bond", Field: "slaves", Role: NameChecked, Many: true},
	{Path: "/interface/gre", Field: "interface", Role: NameChecked},
	{Path: "/interface/ipip", Field: "interface", Role: NameChecked},
	{Path: "/interface/sit", Field: "interface", Role: NameChecked},
	{Path: "/interface/vxlan", Field: "interface", Role: NameChecked},
	{Path: "/ip/address", Field: "interface", Role: NameChecked},
	{Path: "/ip/neighbor", Field: "interface", Role: NameChecked},
	{Path: "/ip/settings/interface", Field: "interface", Role: NameChecked},
	{Path: "/ipv6/address", Field: "interface", Role: NameChecked},
	{Path: "/ipv6/neighbor", Field: "interface", Role: NameChecked},
	{Path: "/ipv6/settings/interface", Field: "interface", Role: NameChecked},

	{Path: "/container/network", Field: "interface", Role: NameElsewhere},
	{Path: "/firewall/alias-list", Field: "interface", Role: NameElsewhere},
	{Path: "/firewall/mangle", Field: "clamp-interface", Role: NameElsewhere},
	{Path: "/firewall/mangle", Field: "dst-interface", Role: NameElsewhere},
	{Path: "/firewall/nat", Field: "dst-interface", Role: NameElsewhere},
	{Path: "/firewall/rule", Field: "dst-interface", Role: NameElsewhere},
	{Path: "/firewall/zone", Field: "interfaces", Role: NameChecked, Many: true},
	{Path: "/interface/bond", Field: "primary", Role: NameElsewhere},
	{Path: "/interface/bridge/port", Field: "backup-port", Role: NameElsewhere},
	{Path: "/interface/l2tp-client", Field: "underlay-interface", Role: NameElsewhere},
	{Path: "/interface/pppoe-client", Field: "interface", Role: NameElsewhere},
	{Path: "/ip/dhcp-client", Field: "interface", Role: NameElsewhere},
	{Path: "/ip/dhcp-relay", Field: "interface", Role: NameElsewhere},
	{Path: "/ip/dhcp-server", Field: "interface", Role: NameChecked},
	{Path: "/ip/dhcp-server/class", Field: "interface", Role: NameElsewhere},
	{Path: "/ip/dns/dynamic-server", Field: "interface", Role: NameElsewhere},
	{Path: "/ip/dns/view", Field: "outgoing-interface", Role: NameElsewhere},
	{Path: "/ip/mdns-relay", Field: "from", Role: NameElsewhere, Many: true},
	{Path: "/ip/mdns-relay", Field: "to", Role: NameElsewhere, Many: true},
	{Path: "/ipv6/dhcp-client", Field: "interface", Role: NameElsewhere},
	{Path: "/ipv6/dhcp-relay", Field: "interface", Role: NameElsewhere},
	{Path: "/ipv6/dhcp-relay", Field: "upstream-interface", Role: NameElsewhere},
	{Path: "/ipv6/dhcp-server", Field: "interface", Role: NameChecked},
	{Path: "/ipv6/dhcp-server/class", Field: "interface", Role: NameElsewhere},
	{Path: "/ipv6/nd", Field: "interface", Role: NameElsewhere},
	{Path: "/ipv6/nd/prefix", Field: "interface", Role: NameElsewhere},
	{Path: "/queue/htb", Field: "interface", Role: NameChecked},
	{Path: "/queue/interface", Field: "interface", Role: NameChecked},
	{Path: "/queue/shaper", Field: "interface", Role: NameChecked},
	{Path: "/routing/bfd", Field: "neighbor-interface", Role: NameElsewhere},
	{Path: "/routing/bgp/peer", Field: "source-interface", Role: NameElsewhere},
	{Path: "/routing/bgp/template", Field: "source-interface", Role: NameElsewhere},
	{Path: "/routing/check", Field: "source-interface", Role: NameElsewhere},
	{Path: "/routing/filter", Field: "match-interface", Role: NameElsewhere, Many: true},
	{Path: "/routing/nexthop", Field: "interface", Role: NameElsewhere},
	{Path: "/routing/rule", Field: "interface", Role: NameElsewhere},
	{Path: "/routing/rule", Field: "oif", Role: NameElsewhere},
	{Path: "/system/addon", Field: "outbound-interfaces", Role: NameElsewhere, Many: true},
	{Path: "/system/ha/sync", Field: "interface", Role: NameChecked},
	{Path: "/system/ha/vrrp", Field: "interface", Role: NameChecked},
	{Path: "/system/ha/vrrp", Field: "track-interface", Role: NameChecked, Many: true},
	{Path: "/system/lldp", Field: "interface", Role: NameElsewhere},
	{Path: "/system/ntp/client", Field: "acquisition-device", Role: NameElsewhere},
	{Path: "/system/ntp/client", Field: "hwtimestamp", Role: NameElsewhere, Many: true},
	{Path: "/system/ntp/server", Field: "bind-device", Role: NameElsewhere},
	{Path: "/system/snmp", Field: "engine-id-interface", Role: NameElsewhere},
}

func interfaceRefs(c *schema.Config) []ifRef {
	var out []ifRef
	for _, f := range NameFields {
		if f.Role != NameChecked {
			continue
		}
		for _, r := range c.Rows(f.Path) {
			if f.Many {
				for _, n := range strs(r.Get(f.Field)) {
					out = append(out, ifRef{f.Path, r.ID, f.Field, n})
				}
			} else if n := r.Get(f.Field).Str(); n != "" {
				out = append(out, ifRef{f.Path, r.ID, f.Field, n})
			}
		}
	}
	return out
}

// sparePortName is the name a port with no row is bound under when its kernel name is another
// port's; no row may take it as its own name.
var sparePortName = regexp.MustCompile(`^fwp[0-9]+$`)

// vmacName is the name keepalived gives an instance's virtual-MAC macvlan, fwv<vrid>-<family>
// (schema/ha VMACName).
var vmacName = regexp.MustCompile(`^fwv[0-9]+-[46]$`)

// kernelNames are the fallback devices tunnel modules make by themselves, in every network
// namespace. The kernel refuses changes to them, so a row can't use these names.
var kernelNames = map[string]bool{"gre0": true, "gretap0": true, "erspan0": true, "ip6gre0": true, "tunl0": true,
	"sit0": true, "ip6tnl0": true, "ip_vti0": true, "ip6_vti0": true, "teql0": true}

// KernelDevice reports whether a name is one of those.
func KernelDevice(name string) bool { return kernelNames[name] }

// localAddressWarn says when a tunnel's source isn't one of this box's configured addresses.
// It's a warning, as a dynamic address such as a PPP one can't be known here.
func localAddressWarn(c *schema.RowCheck) {
	l := c.Row.Get("local-address").Str()
	if l == "" {
		return
	}
	for _, r := range ipfam.Addresses(c.Config) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil && p.Addr().String() == l {
			return
		}
	}
	c.Warn("W-TUN-LOCAL", "local-address", "not-on-this-box", "this isn't one of the addresses configured here")
}

// EffectiveMTU is the MTU the config gives an interface, for rules in other packages. The second
// result says whether the config alone can tell.
func EffectiveMTU(c *schema.Config, name string) (int64, bool) { return effectiveMTU(c, name) }

// keptOnAuto are the settings that, put back to their automatic value, are not written, so the kernel
// keeps the value they had until the interface is made again (A-350). Making it again on purpose would
// drop traffic for a setting change, so the commit says so instead.
var keptOnAuto = []struct{ path, field, word string }{
	{Bridge.Path, "mtu", "auto"}, {GRE.Path, "mtu", "auto"}, {IPIP.Path, "mtu", "auto"}, {SIT.Path, "mtu", "auto"},
	{BridgePort.Path, "path-cost", "auto"}, {Ethernet.Path, "irq-affinity", "kernel"},
}

// autoKept warns for each row of those settings that had a value in the config before and has none, or
// the automatic one, now.
func autoKept(c *schema.LintCheck) {
	for _, k := range keptOnAuto {
		for _, r := range c.Config.Rows(k.path) {
			old, ok := c.Previous.Row(k.path, r.ID)
			if !ok {
				continue
			}
			was, now := old.Get(k.field), r.Get(k.field)
			if was.IsZero() || was.IsWord(k.word) || !(now.IsZero() || now.IsWord(k.word)) {
				continue
			}
			c.Warn(schema.Problem{Code: "W-IF-AUTO", Path: k.path, ID: r.ID, Field: k.field, Rule: "auto-keeps-value",
				Message: k.field + " is back to " + k.word + ", and the kernel keeps " + was.Str() + " until the interface is next made again. Disable and enable it to do that now, which drops its traffic for a moment"})
		}
	}
}

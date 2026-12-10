package ha

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/schema"
)

// ObjectScope says how an object type's rows travel between the boxes of a pair.
type ObjectScope int

const (
	// Shared rows replicate, except their NodeSpecific fields, which each box keeps.
	Shared ObjectScope = iota
	// Node rows never leave the box: the whole object is this box's own.
	Node
	// Never are objects with no rows of their own to replicate: views, actions, personal rows.
	Never
)

// reviewed is every object type someone has looked at for scope (M12-1). A test fails on an object
// type that isn't here, so a new one can't replicate until it's been decided. A new field on a
// reviewed object is shared unless it's NodeSpecific: whoever adds a field to an object here looks
// at this list again.
var reviewed = map[string]ObjectScope{
	// Each box's own hardware and addresses. VIPs are /system/ha/vrrp's, which replicate.
	"/interface/ethernet": Node, "/ip/address": Node, "/ipv6/address": Node,
	// A phone plugged into one box is that box's (A-3081).
	"/interface/usb-tether": Node,
	// The box's own identity, keys and disks.
	"/system/certificate": Node, "/system/certificate/acme-account": Node, "/system/master-key": Node,
	"/system/console": Node, "/system/cpu": Node, "/system/disk/health": Node, "/system/disk/smart": Node,
	// Management is reached on each box's own address.
	"/system/service/ssh": Node, "/system/service/web": Node, "/system/service/api": Node,
	// Who may do what is the pair's: both boxes follow one set of groups.
	"/system/user/group": Shared, "/system/secret": Shared, "/system/user/api-token": Shared,
	// Each box keeps its own audit log and forwards it.
	"/system/logging/audit": Node,
	// The update policy is the pair's: the channel, the sources, the trial's checks and the rest replicate,
	// so both boxes follow one policy and update-pair has one to read. Each box keeps its own check
	// slot (flow.json, not config), its own boot environments and its own history.
	"/system/update": Shared, "/system/update/boot-environment": Never, "/system/update/history": Never,
	// Each box backs itself up.
	"/system/backup": Node, "/system/backup/target": Node,
	// Actions and tools, with no config of their own to share.
	"/system/reboot": Never, "/tool/bandwidth-server": Node, "/tool/bandwidth-test": Never, "/tool/firewall-trace": Never,
	"/tool/ping": Never, "/system/lldp": Shared, "/system/lldp/settings": Shared, "/system/lldp/neighbor": Never, "/system/lldp/port": Never, "/tool/traceroute": Never, "/tool/wol": Never, "/tool/dns-lookup": Never, "/tool/capture": Never, "/tool/traffic": Never, "/firewall/simulate": Never,
	// Views and personal rows.
	"/firewall/connection": Never, "/firewall/connection-log": Never, "/firewall/history": Never, "/firewall/listener": Never, "/interface": Never, "/interface/l2tp-client/session": Never,
	"/interface/pppoe-client/session": Never, "/ip/dhcp-client/lease-history": Never, "/ip/dhcp-server/active": Never,
	"/ip/dhcp-server/lease-history": Never, "/ip/dns/dynamic-server": Never, "/ipv6/dhcp-client/prefix-history": Never,
	"/ipv6/dhcp-server/active": Never, "/ipv6/dhcp-server/lease-history": Never, "/log": Never,
	"/system/certificate/challenge": Never, "/system/disk/device": Never, "/system/drift": Never, "/system/allocation": Never, "/system/addresses/stale-literals": Never, "/system/user/preferences": Never, "/system/user/ui-state": Never,
	"/system/user/session": Never, "/system/resource": Never, "/system/ha/status": Never,
	"/system/clock": Shared, "/system/snapshot": Never, "/system/notification": Node, "/system/health/sensor": Node, "/system/health/sensor-reading": Never, "/system/snapshot/settings": Node, "/system/disk": Node, "/system/health": Never, "/system/health/history": Never, "/system/health/settings": Node,
	// HA itself: shared, with config-role, peer-certificate, priority, the unicast fields and the
	// sync addresses NodeSpecific.
	"/system/ha": Shared, "/system/ha/vrrp": Shared, "/system/ha/sync": Shared,
	// /system/identity's name is NodeSpecific.
	"/system/identity": Shared,
	// BIRD (M11). Policy is the pair's: filters, lists, templates, peers, areas and keys replicate.
	// Each box keeps its own router ids, hostname and source addresses: /routing/bird router-id and
	// hostname, /routing/bgp/instance and /routing/ospf/instance router-id, the BGP peer's and
	// template's local-address, /routing/rpki local-address and /routing/bfd neighbor-local-address
	// are NodeSpecific. A dual-session BGP pair's boxes each peer from their own address (A-397).
	"/routing/bird": Shared, "/routing/bgp/instance": Shared, "/routing/bgp/template": Shared, "/routing/bgp/peer": Shared,
	"/routing/bgp/ao-key": Shared, "/routing/ospf/instance": Shared, "/routing/ospf/area": Shared, "/routing/ospf/interface": Shared,
	"/routing/ospf/auth-key": Shared, "/routing/bfd": Shared, "/routing/rpki": Shared, "/routing/rpki/roa": Shared,
	"/routing/filter": Shared, "/routing/prefix-list": Shared, "/routing/community-list": Shared, "/routing/as-path-list": Shared,
	// BIRD's live state, read on each box.
	"/routing/bgp/session": Never, "/routing/bgp/session/history": Never, "/routing/ospf/neighbor": Never, "/routing/bfd/session": Never,
	// Addons (M9) are each box's own: a package is installed, approved and trusted on the box that
	// runs it, so the list, the settings and every addon's own objects under /addon/ stay there (see
	// Scope). What an addon sets is managed state, which never replicates anyway.
	"/system/addon": Node, "/system/addon/settings": Node,
	// Triggers are the pair's policy, as logging rules are; each box runs them against its own state.
	"/system/trigger": Shared, "/system/trigger/condition": Shared, "/system/trigger/action": Shared,
	// The port map and resolver views are firewall and DNS config like their neighbours. An addon's
	// published entries are managed rows, not config, and stay on the box.
	"/firewall/port-map": Shared, "/firewall/port-map/entry": Shared, "/ip/dns/view": Shared, "/ip/dns/view-server": Shared,
	// Containers (M13): config is the pair's (containers.md, HA), images included as rows keyed by
	// digest, which each box fetches for itself. Data datasets and the image store aren't config and
	// never replicate; an active-only container runs on the active box alone.
	"/container": Shared, "/container/env": Shared, "/container/image": Shared, "/container/mount": Shared,
	"/container/network": Shared, "/container/registry": Shared, "/container/settings": Shared,
}

// addonPrefix holds addons' own objects, which come and go with the packages installed on the box.
const addonPrefix = "/addon/"

// shared lists the object types reviewed as wholly shared, beside those above.
var shared = []string{
	"/firewall/alias-list", "/firewall/alias-list/entry", "/firewall/conntrack", "/firewall/ct-timeout-policy", "/firewall/helper",
	"/firewall/ip-database", "/firewall/mangle", "/firewall/nat", "/firewall/policy", "/firewall/rule", "/firewall/service-list",
	"/firewall/settings", "/firewall/zone",
	"/interface/bond", "/interface/bridge", "/interface/bridge/port", "/interface/bridge/vlan", "/interface/gre", "/interface/ipip",
	"/interface/l2tp-client", "/interface/loopback", "/interface/pppoe-client", "/interface/sit", "/interface/veth", "/interface/vlan",
	"/interface/vxlan", "/interface/wireguard", "/interface/wireguard/peer",
	"/ip/dhcp-client", "/ip/dhcp-relay", "/ip/dhcp-server", "/ip/dhcp-server/class", "/ip/dhcp-server/lease", "/ip/dhcp-server/network",
	"/ip/dhcp-server/option", "/ip/dhcp-server/settings", "/ip/dns", "/ip/dns/access", "/ip/dns/blocklist", "/ip/dns/forward",
	"/ip/dns/static", "/ip/mdns-relay", "/ip/neighbor", "/ip/pool", "/ip/settings", "/ip/settings/interface", "/ipv6/neighbor", "/ipv6/settings", "/ipv6/settings/interface",
	"/ipv6/dhcp-client", "/ipv6/dhcp-relay", "/ipv6/dhcp-server", "/ipv6/dhcp-server/class", "/ipv6/dhcp-server/lease",
	"/ipv6/dhcp-server/option", "/ipv6/dhcp-server/settings", "/ipv6/nd", "/ipv6/nd/prefix", "/ipv6/pool",
	"/queue/htb", "/queue/interface", "/queue/settings", "/queue/shaper",
	"/ip/route", "/ipv6/route", "/routing/check", "/routing/nexthop", "/routing/rule", "/routing/table",
	"/system/certificate/authority", "/system/certificate/dns-update", "/system/certificate/management",
	"/system/logging/action", "/system/logging/rule", "/system/logging/settings", "/system/note",
	"/system/ntp/client", "/system/ntp/client/server", "/system/ntp/server", "/system/settings", "/system/shell",
	"/system/snmp", "/system/snmp/trap-target", "/system/snmp/user",
	"/system/user", "/system/user/root-key", "/system/user/settings", "/system/user/ssh-key",
}

func init() {
	for _, p := range shared {
		reviewed[p] = Shared
	}
}

// Scope says how an object type travels, and false for one nobody has reviewed: the replicator
// refuses to run with any such object in the registry.
func Scope(path string) (ObjectScope, bool) {
	if strings.HasPrefix(path, addonPrefix) {
		return Node, true
	}
	s, ok := reviewed[path]
	return s, ok
}

// SharedHash is the canonical shared tree's hash, compared across the pair for config-in-sync.
func SharedHash(reg *schema.Registry, c *schema.Config) string {
	return hashed(reg, c, false, func() string {
		sh, _ := Split(reg, c)
		data, _ := json.Marshal(sh)
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	})
}

// A config never changes once it is made, and the heartbeat asks for the same two hashes of the running
// one every second on both boxes, which rebuilt, marshalled and hashed the whole of it each time: at
// 20,000 rows 70 ms and 89 MB a heartbeat. The last few are kept, by the config's identity.
type hashKey struct {
	reg      *schema.Registry
	cfg      *schema.Config
	firewall bool
}

const hashCacheMax = 8

var hashCache struct {
	sync.Mutex
	order []hashKey
	sums  map[hashKey]string
}

func hashed(reg *schema.Registry, c *schema.Config, firewall bool, compute func() string) string {
	k := hashKey{reg, c, firewall}
	hashCache.Lock()
	sum, ok := hashCache.sums[k]
	hashCache.Unlock()
	if ok {
		return sum
	}
	sum = compute()
	hashCache.Lock()
	defer hashCache.Unlock()
	if hashCache.sums == nil {
		hashCache.sums = map[hashKey]string{}
	}
	if _, ok := hashCache.sums[k]; !ok {
		if len(hashCache.order) >= hashCacheMax {
			delete(hashCache.sums, hashCache.order[0])
			hashCache.order = hashCache.order[1:]
		}
		hashCache.order = append(hashCache.order, k)
	}
	hashCache.sums[k] = sum
	return sum
}

// ReplicaSource is the source a replicated commit is made with on the secondary, so the lint that
// refuses shared commits there lets it by.
const ReplicaSource = "ha-replica"

// lintSecondary is E-HA-50: on the config secondary, a commit that changes the shared tree is
// refused with a pointer to the primary. Only the replicator's own commits change it there.
func lintSecondary(c *schema.LintCheck) {
	if c.Previous == nil || c.Source == ReplicaSource {
		return
	}
	prev := &schema.Effective{Registry: c.Registry, Config: c.Previous}
	g := prev.Rows(Path)
	if len(g) == 0 || g[0].Get("disabled").Bool() || g[0].Get("config-role").Str() != "secondary" {
		return
	}
	if SharedHash(c.Registry, c.Previous) != SharedHash(c.Registry, c.Config) {
		c.Error(schema.Problem{Code: "E-HA-50", Path: Path, ID: schema.SingletonID, Field: "config-role", Rule: "secondary",
			Message: "this box is the config secondary: shared config is committed on the primary and replicates here. Node settings, such as its own addresses, priority and sync addresses, can be committed here"})
	}
}

// Reviewed lists every reviewed object type.
func Reviewed() []string {
	out := make([]string, 0, len(reviewed))
	for p := range reviewed {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

// Unreviewed lists the registry's object types missing from the review.
func Unreviewed(reg *schema.Registry) []string {
	var out []string
	for _, p := range reg.Paths() {
		if _, ok := Scope(p); !ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// Split divides a config into the shared tree, which replicates, and this box's overlay, which
// doesn't: Node objects whole, and the NodeSpecific fields of Shared ones. Never objects are in
// neither.
func Split(reg *schema.Registry, c *schema.Config) (shared, overlay *schema.Config) {
	sb, ob := schema.EmptyConfig().Edit(), schema.EmptyConfig().Edit()
	for _, p := range c.Paths() {
		o := reg.Object(p)
		sc, ok := Scope(p)
		if o == nil || !ok || sc == Never {
			continue
		}
		for _, r := range c.Rows(p) {
			if sc == Node {
				ob.Put(p, r)
				continue
			}
			s, n := schema.NewRow(r.ID, r.Pos), schema.NewRow(r.ID, r.Pos)
			for _, name := range r.Names() {
				if f := o.Field(name); f != nil && f.NodeSpecific {
					n = n.With(name, r.Get(name))
				} else {
					s = s.With(name, r.Get(name))
				}
			}
			sb.Put(p, s)
			if !n.Empty() {
				// The row's name goes with its node fields, so Merge finds the row by name when the
				// primary's copy of it has another id. Merge never copies it back.
				if o.Key != "" {
					n = n.With(o.Key, r.Get(o.Key))
				}
				ob.Put(p, n)
			}
		}
	}
	return sb.Done(), ob.Done()
}

// Foreign lists what a tree meant to be shared carries that is not shared: rows of an object that is
// Node, Never or unreviewed, an object the registry doesn't know, and node-specific fields of a shared
// row. A primary sends only Split's shared half, so anything here is a fault in the primary's split, a
// release skew between the boxes, or a peer sending more than it should (S-6). Each entry names
// the path, and the field for a node field. Sorted.
func Foreign(reg *schema.Registry, c *schema.Config) []string {
	seen := map[string]bool{}
	for _, p := range c.Paths() {
		rows := c.Rows(p)
		if len(rows) == 0 {
			continue
		}
		o := reg.Object(p)
		sc, ok := Scope(p)
		if o == nil || !ok || sc != Shared {
			seen[p] = true
			continue
		}
		for _, r := range rows {
			for _, name := range r.Names() {
				if f := o.Field(name); f != nil && f.NodeSpecific {
					seen[p+" "+name] = true
				}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Merge is the effective config: a shared tree with this box's overlay laid over it.
func Merge(reg *schema.Registry, shared, overlay *schema.Config) *schema.Config {
	b := schema.EmptyConfig().Edit()
	for _, p := range shared.Paths() {
		key := ""
		obj := reg.Object(p)
		if obj != nil {
			key = obj.Key
		}
		for _, r := range shared.Rows(p) {
			n, ok := overlay.Row(p, r.ID)
			if !ok && key != "" && !r.Get(key).IsZero() {
				// Boxes set up apart and then paired gave the same row their own ids: the first
				// replica carries the primary's. The row is the one of the same name, as E-HA-20 reads
				// it, so this box's node fields, such as its priority, stay its own (the lab's
				// TestHAReplicates, where they were lost to the defaults).
				for _, o := range overlay.Rows(p) {
					if o.Get(key).Str() == r.Get(key).Str() {
						n, ok = o, true
						break
					}
				}
			}
			if ok {
				for _, name := range n.Names() {
					// Only node fields: the name carried for matching is the shared tree's to say.
					if obj != nil {
						if f := obj.Field(name); f != nil && !f.NodeSpecific {
							continue
						}
					}
					r = r.With(name, n.Get(name))
				}
			}
			b.Put(p, r)
		}
	}
	for _, p := range overlay.Paths() {
		sc, _ := Scope(p)
		for _, r := range overlay.Rows(p) {
			switch {
			case sc == Node:
				b.Put(p, r)
			case r.ID == schema.SingletonID:
				// A singleton is there even with nothing set, which the shared tree can't hold: one
				// whose only fields are node fields, such as /routing/bird with just its router id,
				// isn't in it. The overlay's row is then the whole row. A collection's row missing
				// from the shared tree was deleted on the primary, so its node fields go with it.
				if _, ok := shared.Row(p, r.ID); !ok {
					b.Put(p, r)
				}
			}
		}
	}
	return b.Done()
}

// RulesetHash is the firewall's config, its /firewall/ objects, hashed: E-HA-47 compares it across
// a pair whose config doesn't replicate while connection state does.
func RulesetHash(reg *schema.Registry, c *schema.Config) string {
	return hashed(reg, c, true, func() string {
		b := schema.EmptyConfig().Edit()
		for _, p := range c.Paths() {
			if sc, ok := Scope(p); !ok || sc == Never || len(p) < 10 || p[:10] != "/firewall/" {
				continue
			}
			for _, r := range c.Rows(p) {
				b.Put(p, r)
			}
		}
		data, _ := json.Marshal(b.Done())
		sum := sha256.Sum256(data)
		return hex.EncodeToString(sum[:])
	})
}

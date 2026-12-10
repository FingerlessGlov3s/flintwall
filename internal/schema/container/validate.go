package container

import (
	"crypto/x509"
	"fmt"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// declared is this package's objects through a registry, which works defaults out.
var declared = sync.OnceValue(func() *schema.Registry {
	// A stub stands for the certificates a registry may name, which are another package's.
	stub := &schema.Object{Path: "/system/certificate", Title: "Certificates", Help: "For references only.", Kind: schema.Collection, Key: "name",
		Fields: []schema.Field{{Name: "name", Type: schema.String(64), Required: true, Help: "Name."}}}
	reg, err := schema.NewRegistry(append(Objects(), stub))
	if err != nil {
		panic(err)
	}
	return reg
})

// Get reads one of this package's rows' fields with its default applied.
func Get(objPath string, r schema.Row, name string) schema.Value {
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	if o := declared().Object(objPath); o != nil {
		if fd := o.Field(name); fd != nil {
			return fd.DefaultValue()
		}
	}
	return schema.Value{}
}

// SettingsRow returns /container/settings with defaults applied through Get.
func SettingsRow(c *schema.Config) schema.Row {
	r, _ := c.Row(SettingsPath, schema.SingletonID)
	return r
}

func strs(v schema.Value) []string {
	var out []string
	for _, it := range v.Items() {
		out = append(out, it.Str())
	}
	return out
}

// BridgeAddrs are a bridge's addresses in /ip/address, as prefixes.
func BridgeAddrs(c *schema.Config, bridge string) []netip.Prefix {
	var out []netip.Prefix
	for _, r := range ipfam.Addresses(c) {
		if r.Get("disabled").Bool() || r.Get("interface").Str() != bridge {
			continue
		}
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// NetworkBridge returns a container's network row and its bridge's name.
func NetworkBridge(c *schema.Config, ct schema.Row) (schema.Row, string, bool) {
	id := ct.Get("network").Str()
	if id == "" {
		return schema.Row{}, "", false
	}
	n, ok := c.Row(NetworkPath, id)
	if !ok {
		return schema.Row{}, "", false
	}
	return n, n.Get("interface").Str(), true
}

// Running says whether a container is enabled as the box runs it: config, with the managed layer
// over it, where a pair's standby holds an active-only container's disabled (A-647). Found on the lab
// (T-CT-9): read from config alone, the standby ran its active-only containers as well.
func Running(e *schema.Effective, id string) bool {
	r, ok := e.Row(Path, id)
	return ok && r.Enabled()
}

// Addresses are a container's addresses as they'd be on eth0: address, and address6 resolved
// against the bridge's IPv6 prefixes if it's a host part. A host part with no prefix on the bridge
// gives nothing yet.
func Addresses(c *schema.Config, ct schema.Row) (v4 netip.Addr, v6 []netip.Addr) {
	if a, err := netip.ParseAddr(ct.Get("address").Str()); err == nil {
		v4 = a
	}
	a6, err := netip.ParseAddr(ct.Get("address6").Str())
	if err != nil {
		return v4, nil
	}
	if !HostPart(a6) {
		return v4, []netip.Addr{a6}
	}
	_, br, ok := NetworkBridge(c, ct)
	if !ok {
		return v4, nil
	}
	for _, p := range BridgeAddrs(c, br) {
		if p.Addr().Is6() && !p.Addr().IsLinkLocalUnicast() && p.Bits() <= 64 {
			v6 = append(v6, WithPrefix(a6, netip.PrefixFrom(p.Addr(), 64)))
		}
	}
	return v4, v6
}

// boxAddrs are every address in /ip/address.
func boxAddrs(c *schema.Config) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	for _, r := range ipfam.Addresses(c) {
		if p, err := netip.ParsePrefix(r.Get("address").Str()); err == nil {
			out[p.Addr()] = r.Get("interface").Str()
		}
	}
	return out
}

func validateSettings(c *schema.RowCheck) {
	// pool-dataset is checked in Lint, which knows the running config.
	if c.Get("disabled").Bool() {
		return
	}
	if c.Get("total-quota").IsZero() && strings.HasPrefix(c.Get("pool-dataset").Str(), "zroot/") {
		c.Warn("W-CT-1", "total-quota", "no-quota", "with no total-quota, containers can fill the OS pool, zroot")
	}
	if tm := c.Get("total-memory-max"); !tm.IsWord("auto") {
		var sum int64
		for _, r := range c.Config.Rows(Path) {
			if !r.Get("disabled").Bool() {
				sum += Get(Path, r, "memory-max").Int()
			}
		}
		if sum > tm.Int() {
			c.Warn("W-CT-3", "total-memory-max", "oversubscribed", fmt.Sprintf("enabled containers' memory-max adds up to %d bytes, more than total-memory-max", sum))
		}
	}
}

// netCaps are the capabilities W-CT-11 warns about.
var netCaps = []string{"CAP_NET_ADMIN", "CAP_NET_RAW"}

// LogRingCap is the most one container's log ring is counted at in what auto leaves the manager: its
// lines are kept as they came, up to log-buffer of log-max-line bytes. A container may be set past it, with a
// warning, and a flood of long lines then holds more than auto counted.
const LogRingCap = 32 << 20

func validateContainer(c *schema.RowCheck) {
	cfg := c.Config
	ref, _ := ParseRef(c.Get("image").Str())
	if ref.Digest != "" {
		if _, ok := cfg.Row(ImagePath, imageRowID(cfg, ref.Digest)); !ok {
			c.Error("E-CT-10", "image", "image-missing", ref.Digest+" isn't an enabled /container/image row: pull it first, or enable its row")
		}
	}

	// A disabled network is not one a container attaches to (A-2520): refused, not run with no network.
	if id := c.Get("network").Str(); id != "" {
		if nr, ok := cfg.Row(NetworkPath, id); ok && nr.Get("disabled").Bool() {
			c.Error("E-CT-25", "network", "network-disabled", "network "+nr.Get("name").Str()+" is disabled: enable it, or attach the container to another network")
		}
	}

	userns := c.Get("userns").Str()
	if u := c.Get("user").Str(); u != "" && userns == "none" && !c.Get("allow-root").Bool() {
		if uid, gid, hasGID, ok := ParseUser(u); ok && uid == 0 {
			c.Error("E-CT-13", "user", "root", "uid 0 with userns=none is the host's root: set allow-root, or use userns=auto")
		} else if ok && gid == 0 {
			c.Error("E-CT-13", "user", "root-group", "gid 0, which a user with no group gets, is the host's root group with userns=none: set user as uid:gid, allow-root, or use userns=auto")
		} else if ok && (reservedHostID(uid) || (hasGID && reservedHostID(gid))) {
			// A-2374: ids below 1000 are the box's own service users, 2000 to 59999 the addons'.
			c.Error("E-CT-13", "user", "reserved-id", "a uid or gid below 1000 or from 2000 to 59999 with userns=none is one of the box's own or an addon's: use a number from 60000 up, or userns=auto")
		}
	}
	caps := strs(c.Get("capabilities"))
	for _, k := range caps {
		if slices.Contains(Refused, k) {
			if !c.Get("force-capability").Bool() {
				c.Error("E-CT-14", "capabilities", "refused", k+" is refused without force-capability")
			} else {
				c.Warn("W-CT-14", "capabilities", "forced", k+" is forced: it reaches past the container's own namespaces")
			}
		}
		if slices.Contains(netCaps, k) {
			c.Warn("W-CT-11", "capabilities", "net-capability", k+" lets the container craft packets. The container-source row keeps it to its own addresses")
		}
	}
	if c.Get("seccomp").Str() == "unconfined" {
		if !c.Get("force-unconfined").Bool() {
			c.Error("E-CT-15", "seccomp", "unconfined", "seccomp=unconfined needs force-unconfined")
		} else {
			c.Warn("W-CT-14", "seccomp", "forced", "seccomp=unconfined lets the container make every system call")
		}
	}
	if c.Get("allow-root").Bool() {
		c.Warn("W-CT-10", "allow-root", "root", "with allow-root and userns=none, uid 0 inside is the host's root")
	}
	if !c.Get("read-only-root").Bool() {
		c.Warn("W-CT-12", "read-only-root", "writable", "a writable root lets the container change its own binaries")
	}
	if c.Get("restart-max").Int() == 0 {
		c.Warn("W-CT-13", "restart-max", "unlimited", "restart-max=0 restarts a failing container for ever")
	}
	if ring := c.Get("log-buffer").Int() * c.Get("log-max-line").Int(); ring > LogRingCap {
		c.Warn("W-CT-18", "log-buffer", "log-ring", fmt.Sprintf("log-buffer times log-max-line is %d bytes the manager may hold for this container's recent lines, and auto counts at most %d: a flood of long lines could pass the manager's memory limit", ring, LogRingCap))
	}
	if userns == "none" {
		c.Warn("W-CT-17", "userns", "shared-ids", "with userns=none the container's uids are the host's, shared with Flintwall's users and addons")
	}

	addr, addr6 := c.Get("address").Str(), c.Get("address6").Str()
	_, bridge, hasNet := NetworkBridge(cfg, c.Row)
	switch {
	case c.Get("network").Str() != "" && addr == "" && addr6 == "":
		c.Error("E-CT-16", "address", "no-address", "a container on a network needs address or address6")
	case c.Get("network").Str() == "" && (addr != "" || addr6 != ""):
		c.Error("E-CT-16", "network", "no-network", "an address needs a network")
	}
	if hasNet {
		prefixes := BridgeAddrs(cfg, bridge)
		if a, err := netip.ParseAddr(addr); err == nil {
			in := false
			for _, p := range prefixes {
				if p.Addr().Is4() && p.Masked().Contains(a) {
					in = true
					if p.Addr() == a {
						c.Error("E-CT-18", "address", "gateway", addr+" is the bridge's own address")
					}
				}
			}
			if !in {
				c.Error("E-CT-17", "address", "outside", addr+" isn't in an IPv4 subnet of "+bridge)
			}
		}
		if a, err := netip.ParseAddr(addr6); err == nil && !HostPart(a) {
			in := false
			for _, p := range prefixes {
				if p.Addr().Is6() && p.Masked().Contains(a) {
					in = true
				}
			}
			if !in {
				c.Error("E-CT-17", "address6", "outside", addr6+" isn't in an IPv6 prefix of "+bridge)
			}
		}
		if _, ok := firewall.ZoneOf(cfg, bridge); ok {
			if !zoneHasPolicy(cfg, zoneName(cfg, bridge)) {
				c.Warn("W-CT-15", "network", "no-policy", "zone "+zoneName(cfg, bridge)+" has no /firewall/policy row, so the container has no network path")
			}
		}
	}
	// Two containers with one address, or a container on an address of the box.
	v4, v6 := Addresses(cfg, c.Row)
	mine := append([]netip.Addr{}, v6...)
	if v4.IsValid() {
		mine = append(mine, v4)
	}
	box := boxAddrs(cfg)
	for _, a := range mine {
		if itf, ok := box[a]; ok && itf != bridge {
			c.Error("E-CT-18", "address", "box-address", a.String()+" is an address of the box, on "+itf)
		}
		for _, o := range cfg.Rows(Path) {
			if o.ID == c.Row.ID || o.Get("disabled").Bool() {
				continue
			}
			o4, o6 := Addresses(cfg, o)
			if o4 == a || slices.Contains(o6, a) {
				c.Error("E-CT-18", "address", "duplicate", a.String()+" is container "+o.Get("name").Str()+"'s too")
			}
		}
	}

	set := SettingsRow(cfg)
	if tm := Get(SettingsPath, set, "total-memory-max"); !tm.IsWord("auto") && c.Get("memory-max").Int() > tm.Int() {
		c.Error("E-CT-19", "memory-max", "above-total", "memory-max is above /container/settings total-memory-max")
	}
	if tc := Get(SettingsPath, set, "total-cpu-max"); !tc.IsWord("auto") && ParseCPUs(c.Get("cpu-max").Str()) > ParseCPUs(tc.Str()) {
		c.Error("E-CT-19", "cpu-max", "above-total", "cpu-max is above /container/settings total-cpu-max")
	}
	mm := c.Get("memory-max").Int()
	if h := c.Get("memory-high"); !h.IsZero() && h.Int() >= mm {
		c.Error("E-CT-21", "memory-high", "above-max", "memory-high must be below memory-max")
	}
	if l := c.Get("memory-low"); !l.IsZero() && l.Int() >= mm {
		c.Error("E-CT-21", "memory-low", "above-max", "memory-low must be below memory-max")
	}
	if c.Get("nofile").Int() > c.Get("nofile-hard").Int() {
		c.Error("E-CT-21", "nofile", "above-hard", "nofile can't be above nofile-hard")
	}
	for _, kv := range strs(c.Get("sysctl")) {
		k, _, _ := strings.Cut(kv, "=")
		if !slices.Contains(SysctlAllowed, k) {
			c.Error("E-CT-22", "sysctl", "not-allowed", k+" isn't a namespaced key a container may set")
		}
	}
	probe := c.Get("health-probe").Str()
	hasCheck := (probe == "exec" && len(c.Get("health-command").Items()) > 0) || (probe == "tcp" && !c.Get("health-port").IsZero())
	if probe == "tcp" && (c.Get("health-port").IsZero() || !hasNet) {
		c.Error("E-CT-23", "health-port", "tcp-probe", "a tcp health probe needs health-port and a network")
	}
	if c.Get("update-policy").Str() == "auto" && !hasCheck {
		c.Error("E-CT-20", "update-policy", "no-health", "update-policy=auto needs a health check to know when to revert")
	}
	// On a pair, a container with data that runs on both boxes keeps two diverging copies.
	if ha, ok := cfg.Row("/system/ha", schema.SingletonID); ok && !ha.Flag("disabled", true) {
		active := slices.Contains(strs(ha.Get("active-only")), c.Row.ID)
		for _, m := range cfg.Rows(MountPath) {
			if m.Get("container").Str() == c.Row.ID && Get(MountPath, m, "type").Str() == "dataset" && !active {
				c.Warn("W-CT-16", "name", "ha-data", "on an HA pair, a container with a dataset mount should be in /system/ha active-only, as data isn't replicated")
				break
			}
		}
	}
}

func zoneName(c *schema.Config, ifname string) string {
	z, _ := firewall.ZoneOf(c, ifname)
	return z
}

func zoneHasPolicy(c *schema.Config, zone string) bool {
	names := firewall.ZoneNames(c)
	for _, r := range c.Rows(firewall.PolicyPath) {
		if r.Get("disabled").Bool() {
			continue
		}
		if names[r.Get("from").Str()] == zone || names[r.Get("to").Str()] == zone {
			return true
		}
	}
	return false
}

// imageRowID finds the /container/image row with a digest.
func imageRowID(c *schema.Config, digest string) string {
	for _, r := range c.Rows(ImagePath) {
		// A disabled row is not one a container may pin (A-2520).
		if r.Get("digest").Str() == digest && !r.Get("disabled").Bool() {
			return r.ID
		}
	}
	return ""
}

// RegistryFor returns the registry row whose host a reference names.
func RegistryFor(c *schema.Config, ref Ref) (schema.Row, bool) {
	for _, r := range c.Rows(RegistryPath) {
		if !r.Get("disabled").Bool() && r.Get("host").Str() == ref.Host {
			return r, true
		}
	}
	return schema.Row{}, false
}

// UnderPrefix says a repository is under a registry's repository-prefix by path segment: the prefix
// itself or a path below it. A string prefix let "acme-mirror/x" through a prefix of "acme"
func UnderPrefix(repo, prefix string) bool {
	p := strings.TrimRight(prefix, "/")
	return p == "" || repo == p || strings.HasPrefix(repo, p+"/")
}

var mutableTag = regexp.MustCompile(`^(latest|stable|main|master|edge|nightly)$`)

func validateImage(c *schema.RowCheck) {
	ref, _ := ParseRef(c.Get("reference").Str())
	reg, ok := RegistryFor(c.Config, ref)
	if !ok && c.Get("source").Str() == "registry" {
		c.Error("E-CT-30", "reference", "no-registry", ref.Host+" isn't a /container/registry host")
	}
	if ok {
		if p := reg.Get("repository-prefix").Str(); p != "" && !UnderPrefix(ref.Repository, p) {
			c.Error("E-CT-30", "reference", "outside-prefix", ref.Repository+" isn't under the registry's repository-prefix "+p)
		}
	}
	if ref.Tag == "" || mutableTag.MatchString(ref.Tag) {
		for _, ct := range c.Config.Rows(Path) {
			ir, _ := ParseRef(ct.Get("image").Str())
			if ir.Digest == c.Get("digest").Str() && Get(Path, ct, "update-policy").Str() == "auto" {
				c.Warn("W-CT-30", "reference", "mutable-tag", "container "+ct.Get("name").Str()+" follows a mutable tag with update-policy=auto")
			}
		}
	}
}

func validateNetwork(c *schema.RowCheck) {
	cfg := c.Config
	br := c.Get("interface").Str()
	var bridge schema.Row
	found := false
	for _, r := range cfg.Rows("/interface/bridge") {
		if r.Get("name").Str() == br {
			bridge, found = r, true
		}
	}
	if !found {
		c.Error("E-CT-40", "interface", "not-a-bridge", br+" isn't an /interface/bridge")
		return
	}
	zone, inZone := firewall.ZoneOf(cfg, br)
	if !inZone {
		c.Error("E-CT-41", "interface", "no-zone", br+" isn't in an enabled /firewall/zone, so its containers' traffic would be unzoned")
	}
	ports := 0
	for _, p := range cfg.Rows("/interface/bridge/port") {
		if p.Get("bridge").Str() == br {
			ports++
		}
	}
	if ports > 0 && !c.Get("force-physical-port").Bool() {
		c.Error("E-CT-42", "interface", "has-port", br+" has ports of its own: containers' traffic could leave at L2. force-physical-port allows it")
	}
	if ports > 0 && c.Get("force-physical-port").Bool() {
		c.Warn("W-CT-41", "force-physical-port", "physical-port", br+"'s ports carry containers' traffic at L2, past the firewall")
	}
	if len(BridgeAddrs(cfg, br)) == 0 {
		c.Error("E-CT-43", "interface", "no-address", br+" has no /ip/address to be the containers' gateway")
	}
	if !c.Get("vlan").IsZero() && !bridge.Get("vlan-filtering").Bool() {
		c.Error("E-CT-44", "vlan", "no-filtering", "vlan needs vlan-filtering on "+br)
	}
	for _, o := range cfg.Rows(NetworkPath) {
		if o.ID != c.Row.ID && o.Get("interface").Str() == br {
			c.Error("E-CT-45", "interface", "shared-bridge", "network "+o.Get("name").Str()+" is on "+br+" too")
		}
	}
	if !c.Get("isolate").Bool() {
		c.Warn("W-CT-40", "isolate", "not-isolated", "with isolate=no, containers on "+br+" reach each other with no zone rule")
	}
	if !inZone {
		return
	}
	names := firewall.ZoneNames(cfg)
	mgmt := map[string]bool{}
	for _, z := range cfg.Rows(firewall.ZonePath) {
		if len(firewall.ZoneManagement(z)) > 0 {
			mgmt[z.Get("name").Str()] = true
		}
	}
	for _, p := range cfg.Rows(firewall.PolicyPath) {
		if p.Get("disabled").Bool() || names[p.Get("from").Str()] != zone {
			continue
		}
		to := names[p.Get("to").Str()]
		if mgmt[to] && firewall.Get(&schema.Object{Path: firewall.PolicyPath}, p, "default-action").Str() == "accept" {
			c.Warn("W-CT-42", "interface", "reaches-management", "zone "+zone+" accepts everything to "+to+", a zone with management")
		}
	}
	checkNAT(c, zone, br)
	checkDNSAccess(c, zone, br)
}

// checkNAT is W-CT-43: a private IPv4 subnet on a container network, a pair out of its zone, and no
// source NAT that could cover it, so its private sources would go out as they are.
func checkNAT(c *schema.RowCheck, zone, br string) {
	cfg := c.Config
	var private []netip.Prefix
	for _, p := range BridgeAddrs(cfg, br) {
		if p.Addr().Is4() && p.Addr().IsPrivate() {
			private = append(private, p.Masked())
		}
	}
	if len(private) == 0 {
		return
	}
	names := firewall.ZoneNames(cfg)
	out := false
	for _, p := range cfg.Rows(firewall.PolicyPath) {
		if !p.Get("disabled").Bool() && names[p.Get("from").Str()] == zone && p.Get("to").Str() != "self" && names[p.Get("to").Str()] != zone {
			out = true
		}
	}
	if !out {
		return
	}
	for _, n := range cfg.Rows(firewall.NATPath) {
		if n.Get("disabled").Bool() {
			continue
		}
		act := n.Get("action").Str()
		if act != "source-nat" && act != "masquerade" {
			continue
		}
		srcs := strs(n.Get("src-address"))
		if len(srcs) == 0 {
			return
		}
		for _, s := range srcs {
			if sp, err := netip.ParsePrefix(s); err == nil {
				for _, p := range private {
					if sp.Contains(p.Addr()) && sp.Bits() <= p.Bits() {
						return
					}
				}
			}
		}
	}
	c.Warn("W-CT-43", "interface", "no-source-nat", fmt.Sprintf("zone %s has a pair out, and no source NAT covers %v, so its private sources would leave as they are", zone, private))
}

// checkDNSAccess is W-CT-44: a container using the box's resolver on a network /ip/dns/access
// doesn't allow.
func checkDNSAccess(c *schema.RowCheck, zone, br string) {
	cfg := c.Config
	uses := false
	for _, ct := range cfg.Rows(Path) {
		if ct.Get("network").Str() == c.Row.ID && len(ct.Get("dns").Items()) == 0 && !ct.Get("disabled").Bool() {
			uses = true
		}
	}
	if !uses {
		return
	}
	for _, a := range cfg.Rows("/ip/dns/access") {
		if a.Get("disabled").Bool() || a.Get("action").Str() == "deny" || a.Get("action").Str() == "refuse" {
			continue
		}
		if a.Get("zone").Str() == zone {
			return
		}
		if p, err := netip.ParsePrefix(a.Get("prefix").Str()); err == nil {
			for _, bp := range BridgeAddrs(cfg, br) {
				if p.Contains(bp.Addr()) && p.Bits() <= bp.Bits() {
					return
				}
			}
		}
	}
	c.Warn("W-CT-44", "interface", "no-dns-access", "containers on "+br+" use the box's resolver, and /ip/dns/access doesn't allow zone "+zone)
}

// reservedDest are mount points a mount can't cover.
var reservedDest = []string{"/", "/proc", "/sys", "/dev", "/run/secrets", "/etc/resolv.conf", "/etc/hosts"}

func validateMount(c *schema.RowCheck) {
	cfg := c.Config
	d := c.Get("destination").Str()
	for _, r := range reservedDest {
		under := r != "/" && strings.HasPrefix(d, r+"/") && r != "/run/secrets"
		if d == r || (r != "/" && strings.HasPrefix(r, d+"/")) || d == "/" || under {
			c.Error("E-CT-50", "destination", "reserved", d+" would cover "+r)
			break
		}
	}
	ctID := c.Get("container").Str()
	if ct, ok := cfg.Row(Path, ctID); ok && d == "/tmp" && Get(Path, ct, "tmpfs-tmp").Int() > 0 {
		c.Error("E-CT-50", "destination", "tmp", "/tmp is the container's tmpfs-tmp: set tmpfs-tmp to 0 to mount here")
	}
	for _, o := range cfg.Rows(MountPath) {
		if o.ID == c.Row.ID || o.Get("container").Str() != ctID {
			continue
		}
		if path.Clean(o.Get("destination").Str()) == d {
			c.Error("E-CT-51", "destination", "duplicate", d+" is mounted twice in this container")
		}
		if o.Get("name").Str() == c.Get("name").Str() {
			c.Error("E-CT-51", "name", "duplicate", "two mounts named "+c.Get("name").Str()+" in this container")
		}
	}
	if c.Get("type").Str() == "dataset" {
		if r := c.Get("reservation"); !r.IsZero() && c.Get("quota").Int() < r.Int() {
			c.Error("E-CT-52", "quota", "below-reservation", "quota is below reservation")
		}
		if tq := Get(SettingsPath, SettingsRow(cfg), "total-quota"); !tq.IsZero() {
			var sum int64
			for _, m := range cfg.Rows(MountPath) {
				if Get(MountPath, m, "type").Str() == "dataset" {
					sum += Get(MountPath, m, "quota").Int()
				}
			}
			if sum > tq.Int() {
				c.Warn("W-CT-50", "quota", "above-total", fmt.Sprintf("mounts' quotas add up to %d bytes, above total-quota", sum))
			}
		}
	}
	if !c.Get("noexec").Bool() {
		c.Warn("W-CT-51", "noexec", "exec", "a writable and executable mount undermines read-only-root")
	}
}

var (
	secretName = regexp.MustCompile(`(?i)PASS|PWD|SECRET|TOKEN|KEY|CREDENTIAL|AUTH`)
	// credential-shaped values: a PEM block, or a prefix well-known services give their tokens.
	credValue = regexp.MustCompile(`-----BEGIN [A-Z ]*(PRIVATE KEY|CERTIFICATE)-----|^(ghp_|gho_|ghs_|github_pat_|glpat-|xox[abpr]-|sk_live_|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})`)
)

func validateEnv(c *schema.RowCheck) {
	val, sec := c.Get("value").Str(), c.Get("secret").Str()
	switch {
	case val != "" && sec != "":
		c.Error("E-CT-60", "value", "both", "set value or secret, not both")
	case val == "" && sec == "":
		c.Error("E-CT-60", "value", "neither", "set value or secret")
	}
	if val != "" {
		if credValue.MatchString(val) {
			c.Error("E-CT-62", "value", "credential", "this value looks like a credential: use secret")
		} else if secretName.MatchString(c.Get("name").Str()) && !c.Get("not-secret").Bool() {
			c.Error("E-CT-61", "value", "secret-name", c.Get("name").Str()+" sounds like a secret: use secret, or not-secret if it isn't")
		}
		if !c.Row.Get("delivery").IsZero() {
			c.Error("E-CT-64", "delivery", "value", "delivery is for a secret")
		}
	}
	if sec != "" && c.Get("delivery").Str() == "env" {
		c.Warn("W-CT-60", "delivery", "env", "a secret in the environment can be read through /proc and by child processes")
	}
	for _, o := range c.Config.Rows(EnvPath) {
		if o.ID != c.Row.ID && o.Get("container").Str() == c.Get("container").Str() && o.Get("name").Str() == c.Get("name").Str() {
			c.Error("E-CT-63", "name", "duplicate", c.Get("name").Str()+" is set twice in this container")
		}
	}
}

func validateRegistry(c *schema.RowCheck) {
	pol := c.Get("signature-policy").Str()
	if pol == "require" && len(c.Get("trusted-key").Items()) == 0 {
		c.Error("E-CT-70", "trusted-key", "no-key", "signature-policy=require needs a trusted-key")
	}
	if pol == "none" && !c.Get("force-no-signature").Bool() {
		c.Error("E-CT-71", "signature-policy", "none", "signature-policy=none needs force-no-signature")
	}
	if pol != "require" {
		c.Warn("W-CT-70", "signature-policy", "unverified", "images from "+c.Get("host").Str()+" may run unsigned or wrongly signed")
	}
	for _, o := range c.Config.Rows(RegistryPath) {
		if o.ID != c.Row.ID && o.Get("host").Str() == c.Get("host").Str() {
			c.Error("E-CT-73", "host", "duplicate", "registry "+o.Get("name").Str()+" has this host too")
		}
	}
	if pem := c.Get("ca-pem").Str(); pem != "" {
		if c.Get("ca-certificate").Str() != "" {
			c.Error("E-CT-98", "ca-pem", "both", "name the registry's CA by ca-certificate or by ca-pem, not both")
		}
		if !x509.NewCertPool().AppendCertsFromPEM([]byte(pem)) {
			c.Error("E-CT-99", "ca-pem", "no-certificate", "ca-pem holds no certificate: paste the CA's PEM, from -----BEGIN CERTIFICATE----- to -----END CERTIFICATE-----")
		}
	}
	if c.Get("password").Str() != "" && c.Get("username").Str() == "" {
		c.Error("E-CT-74", "username", "no-username", "a password needs a username")
	}
}

// reservedHostID reports ids the host's own service users (below 1000) and the
// addons (2000 to 59999) own.
func reservedHostID(id uint32) bool {
	return id < 1000 || (id >= 2000 && id <= 59999)
}

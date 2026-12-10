// Package manifest reads an addon's manifest: who it is, what it runs, what it may touch, the
// limits it asks for, and its own config objects. The manifest is JSON (A-661), read strictly, so
// a misspelt key is an error rather than a capability quietly not granted.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"flintwall.org/flintwall/internal/schema"
)

// APIVersion is the addon API this core speaks. A manifest asking for another is refused.
const APIVersion = 1

// Manifest is manifest.json.
type Manifest struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	APIVersion  int    `json:"api-version"`
	Publisher   string `json:"publisher"`
	Description string `json:"description"`
	// MinPlatform is the oldest Flintwall version it was tested on. Optional, and refused below.
	MinPlatform string `json:"min-platform,omitempty"`
	License     string `json:"license,omitempty"`
	Homepage    string `json:"homepage,omitempty"`
	Source      string `json:"source,omitempty"`
	Changelog   string `json:"changelog,omitempty"`

	Processes    []Process    `json:"processes"`
	Capabilities Capabilities `json:"capabilities"`
	Resources    Resources    `json:"resources,omitempty"`
	// DataQuota is the data dataset's quota, such as 256M. Empty means the platform's default.
	DataQuota string `json:"data-quota,omitempty"`
	// Cache lists directories under /data that are left out of backups. Nothing reads it yet: install
	// says so.
	Cache []string `json:"cache,omitempty"`
	// HA says, per object path the addon writes, what a standby does with it: replicate,
	// rederive or local (ha.md). In the format so packages don't change; nothing acts on it yet and
	// install says so.
	HA map[string]string `json:"ha,omitempty"`
	// Objects are the addon's own config objects, under /addon/<name>.
	Objects []Object `json:"objects,omitempty"`
	UI      UI       `json:"ui,omitempty"`
}

// Process is one program the supervisor starts. All of an addon's processes share its uid,
// cgroup and sandbox.
type Process struct {
	Name   string   `json:"name"`
	Binary string   `json:"binary"` // bin/<arch>/<file>, inside the package
	Args   []string `json:"args,omitempty"`
}

// Capabilities are what the operator approves. Everything an addon can do beyond running is
// here, so the approval screen is the whole of its reach.
type Capabilities struct {
	Claims  []ClaimCap `json:"claims,omitempty"`
	Publish []string   `json:"publish,omitempty"`
	Routes  bool       `json:"routes,omitempty"`
	Events  []string   `json:"events,omitempty"`
	// Read lists path prefixes it may read. Its own /addon/<name> paths are always readable.
	Read    []string `json:"read,omitempty"`
	Secrets bool     `json:"secrets,omitempty"`
	// Notify lets it queue webhooks to the URLs an operator set in its own config rows, sent by the
	// core's sender as flintwall-notify (A-717).
	Notify bool `json:"notify,omitempty"`
	// SetPorts lets it replace the ports of a dynamic service its config row grants it, one whose
	// owner the operator set to the addon, as vpn-manager does with a forwarded port (A-710).
	SetPorts bool `json:"set-ports,omitempty"`
	// HostMetrics shows it the box's CPU, memory, load, uptime, disk and interface counters, read-only:
	// sandbox.HostMetricsFiles, and nothing else of /proc, which it otherwise hasn't at all (A-815).
	HostMetrics bool    `json:"host-metrics,omitempty"`
	Network     Network `json:"network,omitempty"`
}

// HostMetricsItem is host-metrics as the approval screen shows it.
const HostMetricsItem = "read the box's CPU, memory, load, uptime, disk and interface counters"

// ClaimCap is a set of fields of an object type the addon may be granted.
type ClaimCap struct {
	Path   string   `json:"path"`
	Fields []string `json:"fields"`
}

// Network is how the addon reaches, and is reached over, the network.
type Network struct {
	// Outbound says what the addon needs to reach, for the approval screen. Nothing is reachable
	// until the operator grants zones (A-336, A-662).
	Outbound []Outbound `json:"outbound,omitempty"`
	// Listen lists the ports it serves, reached from the zones the operator grants.
	Listen []Listen `json:"listen,omitempty"`
	// BindToDevice lets it set the socket options that pick an interface: SO_BINDTODEVICE and the
	// others in sandbox.IfaceOptions, which its seccomp filter refuses otherwise (A-780). It names
	// no interface: the kernel gives no way to hold an addon to some, so what holds is the
	// firewall, which lets it out only to its outbound-zones.
	BindToDevice bool `json:"bind-to-device,omitempty"`
	// Ping lets it open ping sockets, through net.ipv4.ping_group_range.
	Ping bool `json:"ping,omitempty"`
	// Local lists the box's own services it may reach beyond the resolver, such as tcp/443.
	Local []string `json:"local,omitempty"`
}

// Outbound is one kind of destination, with why.
type Outbound struct {
	Ports []string `json:"ports"` // proto/port or proto/lo-hi, or proto/any
	Why   string   `json:"why"`
}

// Listen is one port the addon serves.
type Listen struct {
	Proto     string `json:"proto"` // tcp or udp
	Port      int    `json:"port"`
	Multicast string `json:"multicast,omitempty"` // a group it joins, such as 239.255.255.250
	Why       string `json:"why"`
}

// Resources are the addon's defaults for the limits /system/addon can override.
type Resources struct {
	MemoryMax  string `json:"memory-max,omitempty"`
	MemoryHigh string `json:"memory-high,omitempty"`
	PidsMax    int    `json:"pids-max,omitempty"`
	CPUWeight  int    `json:"cpu-weight,omitempty"`
	CPUMax     string `json:"cpu-max,omitempty"`
	IOWeight   int    `json:"io-weight,omitempty"`
	NoFile     int    `json:"nofile,omitempty"`
}

// UI places the addon in the generated UI.
type UI struct {
	Section string `json:"section,omitempty"`
	Label   string `json:"label,omitempty"`
}

// portsInRange checks the numbers in a port the patterns let by: 1 to 65535, written without leading
// zeros, and the low end of a range first. nft refuses the whole table over any other, which would
// stop every commit until the addon was removed.
func portsInRange(s string) bool {
	_, ports, _ := strings.Cut(s, "/")
	if ports == "any" {
		return true
	}
	prev := 0
	for i, part := range strings.Split(ports, "-") {
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != part || i > 0 && n < prev {
			return false
		}
		prev = n
	}
	return true
}

var (
	nameRE      = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	publisherRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,31}$`)
	versionRE   = regexp.MustCompile(`^(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,5})(-[0-9A-Za-z.-]{1,32})?$`)
	binaryRE    = regexp.MustCompile(`^bin/x86_64/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	pathRE      = regexp.MustCompile(`^(/[a-z0-9][a-z0-9-]*)+$`)
	fieldRE     = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	portRE      = regexp.MustCompile(`^(tcp|udp)/(any|[0-9]{1,5}(-[0-9]{1,5})?)$`)
	localRE     = regexp.MustCompile(`^(tcp|udp)/[0-9]{1,5}$`)
	sizeRE      = regexp.MustCompile(`^[0-9]{1,12}[KMG]?$`)
	cpuMaxRE    = regexp.MustCompile(`^(max|[0-9]{1,9}) [0-9]{4,7}$`)
	cacheRE     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}(/[A-Za-z0-9][A-Za-z0-9._-]{0,63}){0,7}$`)
)

// Events is the one catalogue of event names an addon can subscribe to (audit: "One event
// catalogue"), with what each carries.
var Events = map[string]string{
	"commit.applied":      "a commit's revision and the paths it changed",
	"interface.state":     "an interface's name, running state and link state",
	"interface.address":   "an interface's addresses, when they change",
	"routing.check.state": "a route check's name and state (routing.md)",
	"system.ha.state":     "the box's HA role (ha.md)",
	"managed.release":     "a claim of this addon's ended, with the row, as when the operator removes a claimed tunnel",
	"dhcp.lease":          "a DHCP or DHCPv6 lease given, renewed or ended, with the address and the client",
	"neighbor":            "a neighbour entry appearing or going, with address and interface",
	"trigger.addon-event": "an addon-event action fired by a trigger, with its event string",
}

// ReservedObjectPaths are paths the core owns, which a capability may name but an addon's own
// objects never take.
const addonRoot = "/addon/"

// Parse reads and checks a manifest.
func Parse(data []byte) (*Manifest, error) {
	if err := plainText(data); err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	// A field's default is any JSON value, and an int's has to stay a whole number, not a float.
	dec.UseNumber()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("manifest: more than one JSON value")
	}
	if err := m.Check(); err != nil {
		return nil, err
	}
	return &m, nil
}

// plainText refuses a manifest with a control character in any string, its keys included: escape
// sequences in a description or a reason would reach the operator's terminal in the approval
// screen, where they could hide what's asked for (A-796). Bidirectional overrides
// reorder what's shown, so they're refused too.
func plainText(data []byte) error {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	var walk func(v any, at string) error
	check := func(s, at string) error {
		for _, r := range s {
			if r < 0x20 || r == 0x7f || r >= 0x80 && r <= 0x9f || r >= 0x202a && r <= 0x202e || r >= 0x2066 && r <= 0x2069 || r == 0x200e || r == 0x200f || r == 0x061c {
				return fmt.Errorf("manifest: %s holds a control character (U+%04X): text is plain, one line", at, r)
			}
		}
		return nil
	}
	walk = func(v any, at string) error {
		switch x := v.(type) {
		case string:
			return check(x, at)
		case []any:
			for i, it := range x {
				if err := walk(it, fmt.Sprintf("%s[%d]", at, i)); err != nil {
					return err
				}
			}
		case map[string]any:
			for k, it := range x {
				if err := check(k, at+" key"); err != nil {
					return err
				}
				if err := walk(it, strings.TrimPrefix(at+"."+k, ".")); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(v, "")
}

// Check returns the first thing wrong with the manifest.
func (m *Manifest) Check() error {
	bad := func(format string, a ...any) error { return fmt.Errorf("manifest: "+format, a...) }
	if !nameRE.MatchString(m.Name) {
		return bad("name %q: 2 to 32 lower-case letters, digits and dashes, starting with a letter", m.Name)
	}
	if !publisherRE.MatchString(m.Publisher) {
		return bad("publisher %q: 2 to 32 lower-case letters, digits and dashes, starting with a letter", m.Publisher)
	}
	if !versionRE.MatchString(m.Version) {
		return bad("version %q: must be major.minor.patch, with an optional -suffix", m.Version)
	}
	if m.APIVersion != APIVersion {
		return bad("api-version %d: this core speaks %d", m.APIVersion, APIVersion)
	}
	if m.MinPlatform != "" && !versionRE.MatchString(m.MinPlatform) {
		return bad("min-platform %q: must be a version", m.MinPlatform)
	}
	if strings.TrimSpace(m.Description) == "" || len(m.Description) > 200 {
		return bad("description: 1 to 200 characters")
	}
	for _, s := range []struct{ n, v string }{{"license", m.License}, {"homepage", m.Homepage}, {"source", m.Source}, {"changelog", m.Changelog}} {
		if len(s.v) > 256 || strings.ContainsAny(s.v, "\r\n\x00") {
			return bad("%s: one line of at most 256 characters", s.n)
		}
	}
	if len(m.Processes) == 0 || len(m.Processes) > 8 {
		return bad("processes: 1 to 8")
	}
	seen := map[string]bool{}
	for _, p := range m.Processes {
		if !nameRE.MatchString(p.Name) || seen[p.Name] {
			return bad("process name %q: missing, malformed or repeated", p.Name)
		}
		seen[p.Name] = true
		if !binaryRE.MatchString(p.Binary) {
			return bad("process %s: binary %q must be bin/x86_64/<file>", p.Name, p.Binary)
		}
		if len(p.Args) > 32 {
			return bad("process %s: at most 32 arguments", p.Name)
		}
		for _, a := range p.Args {
			if len(a) > 256 || strings.ContainsRune(a, 0) {
				return bad("process %s: an argument is too long or holds a NUL", p.Name)
			}
		}
	}
	if err := m.Capabilities.check(m.Name); err != nil {
		return bad("%v", err)
	}
	if err := m.Resources.check(); err != nil {
		return bad("resources: %v", err)
	}
	if m.DataQuota != "" && !sizeRE.MatchString(m.DataQuota) {
		return bad("data-quota %q: a size such as 256M", m.DataQuota)
	}
	for _, c := range m.Cache {
		if !cacheRE.MatchString(c) || strings.Contains(c, "..") {
			return bad("cache %q: a relative directory under /data", c)
		}
	}
	for p, pol := range m.HA {
		if !pathRE.MatchString(p) {
			return bad("ha: %q isn't a path", p)
		}
		if pol != "replicate" && pol != "rederive" && pol != "local" {
			return bad("ha %s: %q must be replicate, rederive or local", p, pol)
		}
	}
	if len(m.UI.Section) > 32 || len(m.UI.Label) > 64 {
		return bad("ui: section up to 32 characters, label up to 64")
	}
	return m.checkObjects()
}

func (c *Capabilities) check(name string) error {
	for _, cl := range c.Claims {
		if !pathRE.MatchString(cl.Path) || strings.HasPrefix(cl.Path, addonRoot) {
			return fmt.Errorf("claim path %q: must be a core object's path", cl.Path)
		}
		if len(cl.Fields) == 0 {
			return fmt.Errorf("claim %s: names no fields", cl.Path)
		}
		for _, f := range cl.Fields {
			if !fieldRE.MatchString(f) {
				return fmt.Errorf("claim %s: bad field %q", cl.Path, f)
			}
			if f == "id" || f == "pos" {
				return fmt.Errorf("claim %s: field %s can't be claimed", cl.Path, f)
			}
		}
	}
	for _, p := range c.Publish {
		if !pathRE.MatchString(p) || strings.HasPrefix(p, addonRoot) {
			return fmt.Errorf("publish path %q: must be a core object's path", p)
		}
	}
	for _, e := range c.Events {
		if _, ok := Events[e]; !ok {
			return fmt.Errorf("event %q isn't in the catalogue", e)
		}
	}
	for _, r := range c.Read {
		if !pathRE.MatchString(r) {
			return fmt.Errorf("read %q: must be a path prefix", r)
		}
		// By what a prefix covers, not its text: /system covers /system/user, and /addon every
		// addon's objects (A-795).
		for _, never := range neverRead {
			if strings.HasPrefix(r, never) || under(never, r) {
				return fmt.Errorf("read %q: secrets and users are never readable by an addon", r)
			}
		}
		if under(addonRoot[:len(addonRoot)-1], r) || strings.HasPrefix(r, addonRoot) && !under(r, addonRoot+name) {
			return fmt.Errorf("read %q: another addon's paths aren't readable", r)
		}
	}
	for _, o := range c.Network.Outbound {
		if len(o.Ports) == 0 || strings.TrimSpace(o.Why) == "" {
			return errors.New("network outbound: each needs ports and a reason")
		}
		for _, p := range o.Ports {
			if !portRE.MatchString(p) || !portsInRange(p) {
				return fmt.Errorf("network outbound port %q: proto/port, proto/lo-hi (1 to 65535, low first) or proto/any", p)
			}
		}
	}
	for _, l := range c.Network.Listen {
		if l.Proto != "tcp" && l.Proto != "udp" {
			return fmt.Errorf("network listen proto %q: tcp or udp", l.Proto)
		}
		// Above 1023, so no capability is needed (audit: "Listening sockets").
		if l.Port < 1024 || l.Port > 65535 {
			return fmt.Errorf("network listen port %d: 1024 to 65535", l.Port)
		}
		if strings.TrimSpace(l.Why) == "" {
			return errors.New("network listen: each needs a reason")
		}
	}
	for _, l := range c.Network.Local {
		if !localRE.MatchString(l) || !portsInRange(l) {
			return fmt.Errorf("network local %q: proto/port, 1 to 65535", l)
		}
	}
	return nil
}

func (r *Resources) check() error {
	for _, s := range []struct{ n, v string }{{"memory-max", r.MemoryMax}, {"memory-high", r.MemoryHigh}} {
		if s.v != "" && !sizeRE.MatchString(s.v) {
			return fmt.Errorf("%s %q: a size such as 64M", s.n, s.v)
		}
	}
	if r.CPUMax != "" && !cpuMaxRE.MatchString(r.CPUMax) {
		return fmt.Errorf("cpu-max %q: \"<quota> <period>\" in microseconds, or \"max <period>\"", r.CPUMax)
	}
	for _, n := range []struct {
		n       string
		v, l, h int
	}{{"pids-max", r.PidsMax, 1, 4096}, {"cpu-weight", r.CPUWeight, 1, 10000}, {"io-weight", r.IOWeight, 1, 10000}, {"nofile", r.NoFile, 16, 65536}} {
		if n.v != 0 && (n.v < n.l || n.v > n.h) {
			return fmt.Errorf("%s %d: %d to %d", n.n, n.v, n.l, n.h)
		}
	}
	return nil
}

// Items lists the capabilities one per line, sorted, in the words the approval screen shows.
// Approval's hash and an upgrade's difference are both over these, so what's hashed is what's
// shown.
func (c Capabilities) Items() []string {
	var out []string
	for _, cl := range c.Claims {
		for _, f := range cl.Fields {
			out = append(out, "claim "+cl.Path+" "+f)
		}
	}
	for _, p := range c.Publish {
		out = append(out, "publish "+p)
	}
	if c.Routes {
		out = append(out, "routes in tables granted to it")
	}
	for _, e := range c.Events {
		out = append(out, "event "+e)
	}
	for _, r := range c.Read {
		out = append(out, "read "+r)
	}
	if c.Secrets {
		out = append(out, "secrets of its own")
	}
	if c.Notify {
		out = append(out, "webhooks to URLs in its own config")
	}
	if c.SetPorts {
		out = append(out, "set the ports of services granted to it")
	}
	if c.HostMetrics {
		out = append(out, HostMetricsItem)
	}
	for _, o := range c.Network.Outbound {
		ports := slices.Clone(o.Ports)
		sort.Strings(ports)
		out = append(out, "outbound "+strings.Join(ports, ",")+": "+o.Why)
	}
	for _, l := range c.Network.Listen {
		s := fmt.Sprintf("listen %s/%d", l.Proto, l.Port)
		if l.Multicast != "" {
			s += " multicast " + l.Multicast
		}
		out = append(out, s+": "+l.Why)
	}
	if c.Network.BindToDevice {
		out = append(out, "bind sockets to any interface")
	}
	if c.Network.Ping {
		out = append(out, "ping")
	}
	for _, l := range c.Network.Local {
		out = append(out, "local "+l)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// Hash is what install's second call must carry as approve=: the SHA-256 of the items, so an
// approval given for one list can't install another.
func (c Capabilities) Hash() string {
	h := sha256.New()
	for _, it := range c.Items() {
		h.Write([]byte(it))
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Added lists what next asks for that prev didn't, which is what an upgrade must have approved.
// Empty means it asks for nothing new.
func Added(prev, next Capabilities) []string {
	had := map[string]bool{}
	for _, it := range prev.Items() {
		had[it] = true
	}
	var out []string
	for _, it := range next.Items() {
		if !had[it] {
			out = append(out, it)
		}
	}
	return out
}

// Root is the path the addon's own objects live under.
func (m *Manifest) Root() string { return addonRoot + m.Name }

// neverRead are the paths no addon reads, whatever its read prefixes say.
var neverRead = []string{"/system/secret", "/system/user"}

// CanRead reports whether the addon may read path: its own paths, and its read prefixes. Secrets,
// users and other addons' objects are never readable, so a manifest installed before Parse refused
// a prefix that covers them still can't read them (A-795).
func (m *Manifest) CanRead(path string) bool {
	if under(path, m.Root()) {
		return true
	}
	for _, never := range neverRead {
		if strings.HasPrefix(path, never) {
			return false
		}
	}
	if under(path, addonRoot[:len(addonRoot)-1]) {
		return false
	}
	for _, r := range m.Capabilities.Read {
		if under(path, r) && !widened(path, r) {
			return true
		}
		// A prefix that covered a path version 7 or 8 moved covers its twin too, and nothing else of /ipv6
		// (A-5222).
		for _, mv := range movedPaths() {
			if under(mv[0], r) && under(path, mv[1]) {
				return true
			}
		}
	}
	return false
}

// movedPaths are the paths versions 7 and 8 moved rows from, each with a table they went to.
func movedPaths() [][2]string {
	return append(append([][2]string(nil), schema.V7Moved...), schema.V8Moved...)
}

// widened says a read prefix covers path only because version 8 put routes under it: /ip covers /ip/route, which
// it didn't when routes were /routing/route. Such a prefix reads the routes only if it covered where they were.
func widened(path, prefix string) bool {
	for _, mv := range schema.V8Moved {
		if under(path, mv[1]) && !under(prefix, mv[1]) {
			return !under(mv[0], prefix)
		}
	}
	return false
}

func under(path, prefix string) bool {
	return path == prefix || strings.HasPrefix(path, prefix+"/")
}

// ClaimFields returns the fields of path the addon may claim.
func (m *Manifest) ClaimFields(path string) []string {
	for _, c := range m.Capabilities.Claims {
		if c.Path == path || movedTwin(c.Path, path) {
			return c.Fields
		}
	}
	return nil
}

// movedTwin reports whether twin is the version 7 twin of path. A manifest naming a moved path is read as
// naming its twin too, so what an approved addon may do is what it could when the path held both families, and
// no more (A-5222).
func movedTwin(path, twin string) bool {
	for _, mv := range movedPaths() {
		if mv[0] == path && mv[1] == twin {
			return true
		}
	}
	return false
}

// MayPublish reports whether the addon may publish rows at path.
func (m *Manifest) MayPublish(path string) bool {
	return slices.ContainsFunc(m.Capabilities.Publish, func(p string) bool { return p == path || movedTwin(p, path) })
}

// Listeners are the local ports network.listen declares, as the core's port-map check reads them
// (A-2491). A port declared twice, such as SSDP's over IPv4 and IPv6, is once.
func (m *Manifest) Listeners() []schema.Listener {
	var out []schema.Listener
	for _, l := range m.Capabilities.Network.Listen {
		x := schema.Listener{Owner: m.Owner(), Proto: l.Proto, Port: l.Port}
		if !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

// accountPaths are the objects that decide who may log in and as what: users, groups, SSH and root
// keys, API tokens (all under /system/user) and the secrets other settings point at. A manifest may
// claim and publish there (owner's decision, 2026-11-22), and the install approval says so in its own
// words, as an addon with this reach can make itself an administrator.
var accountPaths = []string{"/system/user", "/system/group", "/system/secret"}

// AccountItems are the capability lines that reach the box's accounts, keys, tokens or secrets.
func (c Capabilities) AccountItems() []string { return AccountLines(c.Items()) }

// AccountLines picks those of the capability lines that reach the accounts.
func AccountLines(items []string) []string {
	var out []string
	for _, it := range items {
		kind, rest, ok := strings.Cut(it, " ")
		if !ok || kind != "claim" && kind != "publish" {
			continue
		}
		path, _, _ := strings.Cut(rest, " ")
		for _, a := range accountPaths {
			if under(path, a) {
				out = append(out, it)
				break
			}
		}
	}
	return out
}

// AccountWarning is the install approval's warning for a package whose list reaches the accounts, or
// empty. It is not a refusal: the operator may still approve it.
func AccountWarning(items []string) string {
	if len(items) == 0 {
		return ""
	}
	return "this package can change who may log in to the box: it asks for " + strings.Join(items, "; ") +
		". An addon with this reach can add users, put its own SSH key on an administrator, set a password or make an API token, so approving it hands over the whole box. Approve it only if that is what you mean"
}

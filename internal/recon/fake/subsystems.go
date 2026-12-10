package fake

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// SecretReader resolves references inside Apply, as real subsystems will.
type SecretReader interface {
	Get(ref string) ([]byte, error)
}

// The object types behind the fake subsystems. They use every field type and every
// impact class, so the engine and generated surfaces are exercised across all of
// them with only one real object type in the box.
var (
	Link = schema.Object{
		Path: "/test/link", Title: "Test link", Help: "A fake network link.",
		Kind: schema.Collection, Key: "name",
		Fields: []schema.Field{
			{Name: "name", Type: schema.Label, Required: true, Impact: schema.Recreate, Group: "General", Help: "Name of the link."},
			{Name: "mtu", Type: schema.Int(68, 9000).In("bytes"), Default: 1500, Impact: schema.Live, Group: "General", Help: "Largest packet."},
			{Name: "speed", Type: schema.Enum("auto", "100m", "1g"), Default: "auto", Impact: schema.Flap, Group: "Link", Help: "Line speed."},
			{Name: "vlan-id", Type: schema.Int(0, 4094), Default: 0, Impact: schema.Recreate, Group: "Link", Help: "VLAN id. 0 means untagged."},
			{Name: "alias", Type: schema.String(64), Impact: schema.Live, Group: "General", Help: "A label held in the kernel. Not must-hold."},
		},
		Status: []schema.StatusField{
			{Name: "running", Type: schema.Bool, Help: "Whether the link exists in the kernel.", Watchable: true},
			{Name: "ifindex", Type: schema.Int(0, 1<<31), Help: "Kernel index."},
			{Name: "flaps", Type: schema.Int(0, 1<<31), Help: "How often it has bounced."},
		},
		Actions: []schema.Action{{Name: "bounce", Scope: schema.ScopeRow, Help: "Takes the link down and up."}},
	}
	Tunnel = schema.Object{
		Path: "/test/tunnel", Title: "Test tunnel", Help: "A fake tunnel on a link.",
		Kind: schema.Collection, Key: "name",
		Fields: []schema.Field{
			{Name: "name", Type: schema.Label, Required: true, Impact: schema.Recreate, Group: "General", Help: "Name of the tunnel."},
			{Name: "parent", Type: schema.Ref("/test/link"), Required: true, Impact: schema.Recreate, Group: "General", Help: "The link it runs on."},
			{Name: "peer-endpoint", Type: schema.Endpoint, Impact: schema.Peer, Group: "Peer", Help: "Where the peer is, as addr:port or [addr]:port."},
			{Name: "peer-key", Type: schema.SecretType{Fingerprint: keyFingerprint}, Impact: schema.Peer, Group: "Peer", Help: "The shared key."},
			{Name: "address", Type: schema.InterfaceAddress, Impact: schema.Live, Group: "General", Help: "Tunnel address. Often owned by an addon."},
			{Name: "dns", Type: schema.Set(schema.IP, 8), Impact: schema.Live, Group: "General", Help: "DNS servers offered through the tunnel."},
			{Name: "inherit-me", Type: schema.Bool, Default: true, KeepDefault: true, Impact: schema.Live, Group: "General", Help: "A value another row inherits a different one for: set to its default, it stays set."},
		},
		Status: []schema.StatusField{
			{Name: "state", Type: schema.Enum("up", "missing"), Help: "Whether the tunnel exists.", Watchable: true},
			{Name: "peer-resets", Type: schema.Int(0, 1<<31), Help: "How often the peer's session was reset."},
		},
		Validate: func(c *schema.RowCheck) {
			if id := c.Row.Get("parent").Str(); id != "" {
				if p, ok := c.Config.Row("/test/link", id); ok && p.Get("disabled").Bool() {
					c.Warn("L-T01", "parent", "parent-disabled", "the parent link is disabled, so this tunnel won't exist")
				}
			}
		},
	}
	Route = schema.Object{
		Path: "/test/route", Title: "Test route", Help: "A fake route through a tunnel. Its key holds / and :, on purpose.",
		Kind: schema.Collection, Key: "dst", KernelView: true,
		Fields: []schema.Field{
			{Name: "dst", Type: schema.Prefix, Required: true, Impact: schema.Live, Group: "General", Help: "Destination prefix."},
			{Name: "via", Type: schema.Ref("/test/tunnel"), Required: true, Impact: schema.Live, Group: "General", Help: "The tunnel to send it through."},
			{Name: "gateway", Type: schema.LinkIP, Impact: schema.Live, Group: "General", Help: "Next hop. A link-local address can name its link."},
			{Name: "distance", Type: schema.Int(1, 255), Default: 10, Impact: schema.Live, Group: "General", Help: "Lower wins."},
		},
		Status: []schema.StatusField{{Name: "active", Type: schema.Bool, Help: "Whether the route is in the kernel.", Watchable: true},
			{Name: "dynamic", Type: schema.Bool, Help: "True when a subsystem or addon made the route and the configuration did not."},
			{Name: "owner", Type: schema.String(128), Help: "Who made the route: static for a row of the configuration, or the name of what published it."}},
	}
	Policy = schema.Object{
		Path: "/test/policy", Title: "Test policy", Help: "A fake ordered routing policy, which allocates a mark and a table, and needs a terminal blackhole.",
		Kind: schema.Ordered, Key: "name",
		Allocate: []schema.PoolName{schema.PoolRoutingMark, schema.PoolTable},
		Fields: []schema.Field{
			{Name: "name", Type: schema.Label, Required: true, Impact: schema.Live, Group: "General", Help: "Name of the policy."},
			{Name: "action", Type: schema.Enum("lookup", "drop"), Required: true, Impact: schema.Live, Group: "General", Help: "What a match does."},
			{Name: "source-range", Type: schema.Range, Impact: schema.Live, Group: "Match", Help: "Sources this applies to."},
			{Name: "table-size", Type: schema.Int(1, 1024), Impact: schema.Live, Group: "Lookup", Help: "Routes the table may hold.",
				When: &schema.When{Field: "action", Is: []any{"lookup"}}},
		},
	}
	Daemon = schema.Object{
		Path: "/test/daemon", Title: "Test daemon", Help: "A fake supervised daemon, configured by a singleton.",
		Kind: schema.Singleton,
		Fields: []schema.Field{
			{Name: "log-level", Type: schema.Enum("info", "debug"), Default: "info", Impact: schema.Restart, Group: "General", Help: "Needs a restart to change."},
			{Name: "listen", Type: schema.Endpoint, Default: "[2001:db8::53]:53", Impact: schema.Live, Group: "General", Help: "Where it listens."},
			{Name: "timeout", Type: schema.Duration(time.Second, 24*time.Hour), Default: "30s", Impact: schema.Live, Group: "Limits", Help: "How long a request may take."},
			{Name: "buffer", Type: schema.Size(1024, 1<<30), Default: "64K", Impact: schema.Live, Group: "Limits", Help: "Buffer size."},
			{Name: "rate", Type: schema.Rate(1000, 10_000_000_000), Default: "100M", Impact: schema.Live, Group: "Limits", Help: "Rate limit."},
			{Name: "node-id", Type: schema.String(32), Impact: schema.Live, NodeSpecific: true, Group: "HA", Help: "Stays local to this box."},
			{Name: "inherit-me", Type: schema.Bool, Default: true, KeepDefault: true, Impact: schema.Live, Group: "General", Help: "A value another row inherits a different one for: set to its default, it stays set."},
		},
	}
	// Grant is a row an operator commits to let an owner claim fields, the way an
	// addon's config will.
	Grant = schema.Object{
		Path: "/test/grant", Title: "Test grant", Help: "Grants an owner a claim on a tunnel's fields, or the right to publish routes.",
		Kind: schema.Collection, Key: "name",
		Fields: []schema.Field{
			{Name: "name", Type: schema.Label, Required: true, Impact: schema.Live, Group: "General", Help: "Name of the grant."},
			{Name: "owner", Type: schema.Label, Required: true, Impact: schema.Live, Group: "General", Help: "Who gets the claim."},
			{Name: "tunnel", Type: schema.Ref("/test/tunnel"), Impact: schema.Live, Group: "Claim", Help: "The tunnel claimed."},
			{Name: "fields", Type: schema.Set(schema.String(64), 16), Impact: schema.Live, Group: "Claim", Help: "The fields claimed."},
			{Name: "overlay", Type: schema.Bool, Default: false, Impact: schema.Live, Group: "Claim", Help: "Hold the effective value and leave the field editable."},
			{Name: "publish-routes", Type: schema.Bool, Default: false, Impact: schema.Live, Group: "Claim", Help: "May publish rows in /test/route."},
			{Name: "publish-policies", Type: schema.Bool, Default: false, Impact: schema.Live, Group: "Claim", Help: "May publish rows in /test/policy, which need numbers."},
			{Name: "on-release", Type: schema.Enum("clear", "keep"), Default: "clear", Impact: schema.Live, Group: "Claim", Help: "What happens to the values when this goes."},
		},
		Grants: grantClaims,
	}
)

func keyFingerprint(plain []byte) string {
	s := sha256.Sum256(append([]byte("fake-public-key:"), plain...))
	return "pub:" + hex.EncodeToString(s[:6])
}

func grantClaims(r schema.Row) []schema.Claim {
	owner := r.Get("owner").Str()
	release := schema.OnRelease(r.Get("on-release").Str())
	if release == "" {
		release = schema.ReleaseClear
	}
	var out []schema.Claim
	if t := r.Get("tunnel"); !t.IsZero() {
		var fields []string
		for _, v := range r.Get("fields").Items() {
			fields = append(fields, v.Str())
		}
		out = append(out, schema.Claim{Owner: owner, Path: Tunnel.Path, ID: t.Str(), Fields: fields,
			Overlay: r.Get("overlay").Bool(), OnRelease: release})
	}
	if r.Get("publish-routes").Bool() {
		out = append(out, schema.Claim{Owner: owner, Path: Route.Path, Publish: true, OnRelease: release})
	}
	if r.Get("publish-policies").Bool() {
		out = append(out, schema.Claim{Owner: owner, Path: Policy.Path, Publish: true, OnRelease: release})
	}
	return out
}

// Objects returns the fake object types.
func Objects() []*schema.Object {
	return []*schema.Object{&Link, &Tunnel, &Route, &Policy, &Daemon, &Grant}
}

// want is one object a subsystem wants in the kernel.
type want struct {
	Attrs   map[string]string
	Because string
	// Attr impacts, for choosing how to apply a change.
	Impacts map[string]schema.Impact
	// Soft attributes are reported when wrong, but don't revert a commit.
	Soft []string
}

// have is what's actually there, plus what depends on it.
type have struct {
	Attrs    map[string]string
	Children []recon.Ref
}

type sub struct {
	name    string
	deps    []string
	kind    string
	k       *Kernel
	secrets SecretReader
	desired func(*schema.Effective) (map[string]want, error)
	paths   []string
	status  func(k *Kernel, row schema.EffRow) map[string]any
}

// subsystemOfKind maps a kernel kind to the subsystem owning it, for reporting what
// a destructive op takes with it. A real subsystem knows this from netlink's view
// of what's on an interface.
func subsystemOfKind(kind string) string {
	switch kind {
	case "link":
		return "fake-link"
	case "tunnel":
		return "fake-tunnel"
	case "route":
		return "fake-route"
	case "table", "rule":
		return "fake-policy"
	case "daemon":
		return "fake-daemon"
	}
	return ""
}

func (s *sub) Name() string        { return s.name }
func (s *sub) DependsOn() []string { return s.deps }

func (s *sub) Desired(e *schema.Effective) (recon.State, error) { return s.desired(e) }

func (s *sub) Actual(ctx context.Context) (recon.State, error) {
	kinds := []string{s.kind}
	if s.kind == "table" {
		kinds = []string{"table", "rule"}
	}
	out := map[string]have{}
	for _, kind := range kinds {
		objs, err := s.k.Read(kind)
		if err != nil {
			return nil, err
		}
		for key, o := range objs {
			h := have{Attrs: o.Attrs}
			for _, child := range s.k.Children(key) {
				ckind, _, _ := strings.Cut(child, "/")
				h.Children = append(h.Children, recon.Ref{Subsystem: subsystemOfKind(ckind), Object: child})
			}
			out[key] = h
		}
	}
	return out, nil
}

// Without removes objects a dependency's op will destroy, so Plan lists them for
// remaking, and the preview shows that.
func (s *sub) Without(actual recon.State, gone []string) recon.State {
	a := actual.(map[string]have)
	out := make(map[string]have, len(a))
	for key, h := range a {
		if !slices.Contains(gone, key) {
			out[key] = h
		}
	}
	return out
}

func sortedWantKeys(m map[string]want) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sortKeys(out)
	return out
}

// sortKeys orders keys so a table comes before the rule that uses it: a rule must
// never point at an empty table. Removal runs this order backwards.
func sortKeys(keys []string) {
	rank := func(k string) int {
		if strings.HasPrefix(k, "rule/") {
			return 1
		}
		return 0
	}
	sort.Slice(keys, func(i, j int) bool {
		if rank(keys[i]) != rank(keys[j]) {
			return rank(keys[i]) < rank(keys[j])
		}
		return keys[i] < keys[j]
	})
}

// Plan compares and returns only the differences. A nil actual means a full apply.
func (s *sub) Plan(desired, actual recon.State) []recon.Op {
	wants := desired.(map[string]want)
	full := actual == nil
	var haves map[string]have
	if !full {
		haves = actual.(map[string]have)
	}
	var ops []recon.Op
	for _, key := range sortedWantKeys(wants) {
		w := wants[key]
		h, exists := haves[key]
		if full || !exists {
			ops = append(ops, recon.Op{Kind: "create", Object: key, Impact: schema.Live, Because: w.Because, Data: w})
			continue
		}
		changed, impact := diffAttrs(w, h.Attrs)
		if len(changed) == 0 {
			continue
		}
		op := recon.Op{Kind: kindFor(impact), Object: key, Detail: strings.Join(changed, ","), Impact: impact, Because: w.Because, Data: w}
		if impact == schema.Recreate {
			op.Destroys = h.Children
		}
		ops = append(ops, op)
	}
	keys := make([]string, 0, len(haves))
	for key := range haves {
		keys = append(keys, key)
	}
	sortKeys(keys)
	slices.Reverse(keys)
	for _, key := range keys {
		if _, ok := wants[key]; !ok {
			ops = append(ops, recon.Op{Kind: "delete", Object: key, Impact: schema.Recreate, Remove: true})
		}
	}
	return ops
}

func diffAttrs(w want, have map[string]string) ([]string, schema.Impact) {
	var changed []string
	impact := schema.Live
	names := map[string]bool{}
	for n := range w.Attrs {
		names[n] = true
	}
	for n := range have {
		names[n] = true
	}
	for n := range names {
		if w.Attrs[n] != have[n] {
			changed = append(changed, n)
			if i := w.Impacts[n]; i > impact {
				impact = i
			}
		}
	}
	sort.Strings(changed)
	return changed, impact
}

func kindFor(i schema.Impact) string {
	switch i {
	case schema.Peer:
		return "peer-reset"
	case schema.Flap:
		return "flap"
	case schema.Restart:
		return "restart"
	case schema.Recreate:
		return "recreate"
	}
	return "update"
}

func (s *sub) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if err := s.k.Check(op.Object); err != nil {
			return err
		}
	}
	return nil
}

func (s *sub) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		if op.Remove {
			if err := s.k.Do("delete", op.Object, nil); err != nil {
				return err
			}
			continue
		}
		attrs, err := s.resolve(op.Data.(want).Attrs)
		if err != nil {
			return err
		}
		if err := s.k.Do(op.Kind, op.Object, attrs); err != nil {
			return err
		}
	}
	return nil
}

// resolve turns a secret reference into what the kernel holds. The fake keeps a hash,
// so tests can prove the right value arrived, and the kernel's file can be searched
// for a planted secret along with everything else. The reference is kept beside it,
// as a real subsystem keeps a key's public half to compare by.
func (s *sub) resolve(attrs map[string]string) (map[string]string, error) {
	ref, ok := attrs["key-ref"]
	if !ok {
		return attrs, nil
	}
	if s.secrets == nil {
		return nil, errors.New("no secret store")
	}
	plain, err := s.secrets.Get(ref)
	if err != nil {
		return nil, err
	}
	out := copyAttrs(attrs)
	out["key-hash"] = KeyHash(plain)
	return out, nil
}

// KeyHash is what the fake kernel stores for a key.
func KeyHash(plain []byte) string {
	h := sha256.Sum256(plain)
	return hex.EncodeToString(h[:])
}

func (s *sub) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	wants := desired.(map[string]want)
	kinds := []string{s.kind}
	if s.kind == "table" {
		kinds = []string{"table", "rule"}
	}
	objs := map[string]Obj{}
	for _, kind := range kinds {
		m, err := s.k.Read(kind)
		if err != nil {
			return []recon.Drift{{Object: kind, Field: "read", Want: "readable", Got: err.Error(), MustHold: true}}
		}
		for key, o := range m {
			objs[key] = o
		}
	}
	var out []recon.Drift
	for _, key := range sortedWantKeys(wants) {
		w := wants[key]
		o, ok := objs[key]
		if !ok {
			if why := s.k.followOf(key); why != "" {
				out = append(out, recon.Drift{Object: key, Field: "present", Want: "yes", Got: "check-failed", Follows: why})
				continue
			}
			out = append(out, recon.Drift{Object: key, Field: "present", Want: "yes", Got: "no", MustHold: true})
			continue
		}
		names := make([]string, 0, len(w.Attrs))
		for n := range w.Attrs {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			if o.Attrs[n] != w.Attrs[n] {
				out = append(out, recon.Drift{Object: key, Field: n, Want: w.Attrs[n], Got: o.Attrs[n], MustHold: !slices.Contains(w.Soft, n)})
			}
		}
		if ref, ok := w.Attrs["key-ref"]; ok && s.secrets != nil {
			if plain, err := s.secrets.Get(ref); err == nil && o.Attrs["key-hash"] != KeyHash(plain) {
				out = append(out, recon.Drift{Object: key, Field: "key-hash", Want: "(the configured key)", Got: "(a different key)", MustHold: true})
			}
		}
	}
	for key := range objs {
		if _, ok := wants[key]; !ok {
			out = append(out, recon.Drift{Object: key, Field: "present", Want: "no", Got: "yes", MustHold: true})
		}
	}
	return out
}

func (s *sub) StatusPaths() []string { return s.paths }

func (s *sub) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	if s.status == nil {
		return map[string]any{}, nil
	}
	return s.status(s.k, row), nil
}

// New returns the fake subsystems: link, then tunnel, then route, then policy, then
// daemon. The order is declared, not assumed: tests run them through the same graph
// as real ones.
func New(k *Kernel, secrets SecretReader) []recon.Subsystem {
	return []recon.Subsystem{
		&sub{name: "fake-link", kind: "link", k: k, secrets: secrets, desired: desiredLinks, paths: []string{Link.Path}, status: linkStatus},
		&sub{name: "fake-tunnel", kind: "tunnel", deps: []string{"fake-link"}, k: k, secrets: secrets, desired: desiredTunnels, paths: []string{Tunnel.Path}, status: tunnelStatus},
		&sub{name: "fake-route", kind: "route", deps: []string{"fake-tunnel"}, k: k, secrets: secrets, desired: desiredRoutes, paths: []string{Route.Path}, status: routeStatus},
		&sub{name: "fake-policy", kind: "table", deps: []string{"fake-route"}, k: k, secrets: secrets, desired: desiredPolicies, paths: []string{Policy.Path}},
		&sub{name: "fake-daemon", kind: "daemon", deps: []string{"fake-policy"}, k: k, secrets: secrets, desired: desiredDaemon, paths: []string{Daemon.Path}},
	}
}

func linkStatus(k *Kernel, row schema.EffRow) map[string]any {
	o, ok := k.Object("link/" + row.Get("name").Str())
	return map[string]any{"running": ok, "ifindex": o.Index, "flaps": o.Flaps}
}

func tunnelStatus(k *Kernel, row schema.EffRow) map[string]any {
	o, ok := k.Object("tunnel/" + row.Get("name").Str())
	state := "missing"
	if ok {
		state = "up"
	}
	return map[string]any{"state": state, "peer-resets": o.PeerResets}
}

func routeStatus(k *Kernel, row schema.EffRow) map[string]any {
	_, ok := k.Object("route/" + row.Get("dst").Str())
	return map[string]any{"active": ok, "dynamic": false, "owner": "static"}
}

func desiredLinks(e *schema.Effective) (map[string]want, error) {
	out := map[string]want{}
	impacts := fieldImpacts(&Link, map[string]string{"mtu": "mtu", "speed": "speed", "vlan": "vlan-id", "alias": "alias"})
	for _, r := range e.Rows(Link.Path) {
		if !r.Enabled() {
			continue
		}
		attrs := map[string]string{
			"mtu":   text(r.Get("mtu")),
			"speed": r.Get("speed").Str(),
			"vlan":  text(r.Get("vlan-id")),
		}
		if a := r.Get("alias").Str(); a != "" {
			attrs["alias"] = a
		}
		out["link/"+r.Get("name").Str()] = want{Attrs: attrs, Impacts: impacts, Soft: []string{"alias"}}
	}
	return out, nil
}

func fieldImpacts(o *schema.Object, attrToField map[string]string) map[string]schema.Impact {
	out := map[string]schema.Impact{}
	for attr, field := range attrToField {
		out[attr] = o.Field(field).Impact
	}
	return out
}

func text(v schema.Value) string { return v.String() }

func linkKey(e *schema.Effective, id string) (string, bool) {
	r, ok := e.Row(Link.Path, id)
	if !ok || !r.Enabled() {
		return "", false
	}
	return "link/" + r.Get("name").Str(), true
}

func tunnelKey(e *schema.Effective, id string) (string, bool) {
	r, ok := e.Row(Tunnel.Path, id)
	if !ok || !r.Enabled() {
		return "", false
	}
	if _, ok := linkKey(e, r.Get("parent").Str()); !ok {
		return "", false
	}
	return "tunnel/" + r.Get("name").Str(), true
}

func desiredTunnels(e *schema.Effective) (map[string]want, error) {
	out := map[string]want{}
	impacts := fieldImpacts(&Tunnel, map[string]string{"parent": "parent", "endpoint": "peer-endpoint", "key-ref": "peer-key", "address": "address", "dns": "dns"})
	for _, r := range e.Rows(Tunnel.Path) {
		parent, ok := linkKey(e, r.Get("parent").Str())
		if !ok || !r.Enabled() {
			continue
		}
		attrs := map[string]string{"parent": parent}
		for attr, field := range map[string]string{"endpoint": "peer-endpoint", "key-ref": "peer-key", "address": "address"} {
			if v := r.Get(field).Str(); v != "" {
				attrs[attr] = v
			}
		}
		if v := r.Get("dns"); !v.IsZero() {
			attrs["dns"] = v.String()
		}
		out["tunnel/"+r.Get("name").Str()] = want{Attrs: attrs, Impacts: impacts}
	}
	return out, nil
}

func desiredRoutes(e *schema.Effective) (map[string]want, error) {
	out := map[string]want{}
	impacts := map[string]schema.Impact{}
	for _, r := range e.Rows(Route.Path) {
		via, ok := tunnelKey(e, r.Get("via").Str())
		if !ok || !r.Enabled() {
			continue
		}
		attrs := map[string]string{"via": via, "distance": text(r.Get("distance"))}
		if g := r.Get("gateway").Str(); g != "" {
			attrs["gateway"] = g
		}
		out["route/"+r.Get("dst").Str()] = want{Attrs: attrs, Impacts: impacts}
	}
	return out, nil
}

// desiredPolicies derives what no row names directly: each lookup policy needs a table
// with a terminal blackhole, in before the rule that uses it (R-10). Each row's key
// holds its permanent numbers, so its neighbours can come and go without moving them.
func desiredPolicies(e *schema.Effective) (map[string]want, error) {
	out := map[string]want{}
	impacts := map[string]schema.Impact{}
	for _, r := range e.Rows(Policy.Path) {
		if !r.Enabled() {
			continue
		}
		mark, ok1 := e.ID(schema.PoolRoutingMark, r.ID)
		table, ok2 := e.ID(schema.PoolTable, r.ID)
		if !ok1 || !ok2 {
			return nil, fmt.Errorf("policy %s has no numbers allocated", r.ID)
		}
		name := r.Get("name").Str()
		attrs := map[string]string{
			"mark":   fmt.Sprint(schema.Pools[schema.PoolRoutingMark].Encode(mark)),
			"action": r.Get("action").Str(),
			"order":  r.Pos,
		}
		if s := r.Get("source-range").Str(); s != "" {
			attrs["source"] = s
		}
		if r.Get("action").Str() == "lookup" {
			attrs["table"] = fmt.Sprintf("table/%d", table)
			out[attrs["table"]] = want{
				Attrs:   map[string]string{"terminal": "blackhole"},
				Because: "policy " + name + " needs a terminal blackhole",
				Impacts: impacts,
			}
		}
		out["rule/"+name] = want{Attrs: attrs, Impacts: impacts}
	}
	return out, nil
}

func desiredDaemon(e *schema.Effective) (map[string]want, error) {
	r := e.Rows(Daemon.Path)[0]
	impacts := fieldImpacts(&Daemon, map[string]string{"log-level": "log-level", "listen": "listen", "timeout": "timeout", "buffer": "buffer", "rate": "rate"})
	return map[string]want{"daemon/main": {
		Attrs: map[string]string{
			"log-level": r.Get("log-level").Str(),
			"listen":    r.Get("listen").Str(),
			"timeout":   r.Get("timeout").Str(),
			"buffer":    text(r.Get("buffer")),
			"rate":      text(r.Get("rate")),
		},
		Impacts: impacts,
	}}, nil
}

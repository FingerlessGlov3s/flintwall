package commit

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// AddonOwner is the managed-layer owner an addon writes as (A-663).
func AddonOwner(name string) string { return "addon:" + name }

func addonName(owner string) (string, bool) { return strings.CutPrefix(owner, "addon:") }

// addonField is a /system/addon setting with its default applied: a row holds only what was set,
// and disabled's default is yes.
func addonField(r schema.Row, name string) schema.Value {
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	// The package's declaration, which hasn't been through a registry, so its default is read
	// from its input form.
	f := system.Addon.Field(name)
	if f == nil || f.Default == nil {
		return schema.Value{}
	}
	v, _ := f.Type.Normalize(f.Default)
	return v
}

func addonEnabled(r schema.Row) bool { return !addonField(r, "disabled").Bool() }

func addonRow(c *schema.Config, name string) (schema.Row, bool) {
	for _, r := range c.Rows(system.AddonPath) {
		if r.Get("name").Str() == name {
			return r, true
		}
	}
	return schema.Row{}, false
}

// addonClaims applies /system/addon to the claims addons' config rows grant. A running addon keeps
// them. A disabled one, or one with no row, loses its right to publish, so its published rows go
// (R-55), and its claimed fields follow on-release: clear lets them go, keep holds them frozen,
// unwritable and still read-only to operators (audit, wrong item 6).
func addonClaims(c *schema.Config, claims []schema.Claim) []schema.Claim {
	out := claims[:0:0]
	for _, cl := range claims {
		name, ok := addonName(cl.Owner)
		if !ok {
			out = append(out, cl)
			continue
		}
		row, ok := addonRow(c, name)
		running := ok && addonEnabled(row)
		switch {
		case running:
			out = append(out, cl)
		case cl.Publish, cl.SetPorts:
		case ok && addonField(row, "on-release").Str() == string(schema.ReleaseKeep):
			cl.Frozen = true
			cl.OnRelease = schema.ReleaseKeep
			out = append(out, cl)
		}
	}
	return out
}

// addonLimits are the write buckets and counters per addon (audit: "Rate of managed writes",
// "Size of managed state").
type addonLimits struct {
	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens  float64
	last    time.Time
	refused int64
}

// take spends one token, refilled at rate a second up to burst.
func (l *addonLimits) take(name string, now time.Time, rate, burst int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.buckets == nil {
		l.buckets = map[string]*bucket{}
	}
	b := l.buckets[name]
	if b == nil {
		b = &bucket{tokens: float64(burst), last: now}
		l.buckets[name] = b
	}
	b.tokens = min(float64(burst), b.tokens+now.Sub(b.last).Seconds()*float64(rate))
	b.last = now
	if b.tokens < 1 {
		b.refused++
		return false
	}
	b.tokens--
	return true
}

// Refused is how many writes an addon has had refused by its rate, for status.
func (e *Engine) AddonWritesRefused(name string) int64 {
	e.addonLimits.mu.Lock()
	defer e.addonLimits.mu.Unlock()
	var n int64
	for _, k := range []string{name, "any:" + name} {
		if b := e.addonLimits.buckets[k]; b != nil {
			n += b.refused
		}
	}
	return n
}

// Rates for an addon's calls that aren't managed writes: its log lines, which
// it can send much faster than anything reads them, have a bucket of their own; a secret read and a
// set-ports spend from its write bucket, as each is audited or changes the kernel.
const (
	addonLogRate  = 20
	addonLogBurst = 200
	// Every call on the socket that does the core's work but is not a write, a secret read, a
	// set-ports or a log line (reads, status, row status, ready, an event stream's connect) spends
	// from one bucket. No honest addon meets it: a few hundred calls a second.
	addonAnyRate  = 300
	addonAnyBurst = 600
)

// AddonCallRate spends one token of an addon's for a call: "any" (reads and the rest), "log", or "secret" and "set-ports" from
// the write bucket. A call over the rate is refused, and counted with refused writes.
func (e *Engine) AddonCallRate(owner, call string) error {
	name, ok := addonName(owner)
	if !ok {
		return nil
	}
	if call == "any" {
		if !e.addonLimits.take("any:"+name, e.now(), addonAnyRate, addonAnyBurst) {
			return refuse(ErrRateLimited, "E-RATE", "call-rate", system.AddonPath, fmt.Sprintf("%s is over %d calls a second", name, addonAnyRate))
		}
		return nil
	}
	if call == "log" {
		if !e.addonLimits.take("log:"+name, e.now(), addonLogRate, addonLogBurst) {
			return refuse(ErrRateLimited, "E-RATE", "log-rate", system.AddonPath, fmt.Sprintf("%s is over %d log lines a second", name, addonLogRate))
		}
		return nil
	}
	_, cfg := e.Running()
	row, ok := addonRow(cfg, name)
	if !ok {
		return refuse(ErrForbidden, "E-ADDON", "disabled", system.AddonPath, name+" isn't configured")
	}
	rate := addonField(row, "write-rate").Int()
	if !e.addonLimits.take(name, e.now(), rate, addonField(row, "write-burst").Int()) {
		return refuse(ErrRateLimited, "E-RATE", "write-rate", system.AddonPath, fmt.Sprintf("%s is over its write-rate of %d a second", name, rate))
	}
	return nil
}

// AddonRowID finds a row of an addon's own objects by id or key, so status is kept only for rows
// that exist, and under the row's id (S-4).
func (e *Engine) AddonRowID(path, selector string) (string, bool) {
	o := e.reg.Object(path)
	if o == nil {
		return "", false
	}
	_, cfg := e.Running()
	r, ok := schema.FindRow(o, cfg, selector)
	return r.ID, ok
}

// addonGate is what an addon's managed write must pass before anything else: it's enabled, within
// its write rate, and, when publishing, under max-published. Owners that aren't addons pass.
func (e *Engine) addonGate(c *schema.Config, owner string, publishing bool) error {
	name, ok := addonName(owner)
	if !ok {
		return nil
	}
	row, ok := addonRow(c, name)
	if !ok || !addonEnabled(row) {
		return refuse(ErrForbidden, "E-ADDON", "disabled", system.AddonPath, name+" isn't enabled, so it can't write")
	}
	rate := addonField(row, "write-rate").Int()
	if !e.addonLimits.take(name, e.now(), rate, addonField(row, "write-burst").Int()) {
		return refuse(ErrRateLimited, "E-RATE", "write-rate", system.AddonPath,
			fmt.Sprintf("%s is over its write-rate of %d a second", name, rate))
	}
	if publishing {
		n := 0
		for _, r := range e.managedSnapshot() {
			if r.Owner == owner && r.Published {
				n++
			}
		}
		if max := addonField(row, "max-published").Int(); int64(n) >= max {
			return refuse(ErrConflict, "E-MAXPUB", "max-published", system.AddonPath,
				fmt.Sprintf("%s has published %d rows, its max-published", name, n))
		}
	}
	return nil
}

// ManagedOwnerRecords lists what an owner has set and published, as uninstall's preview shows it.
func (e *Engine) ManagedOwnerRecords(owner string) []string {
	var out []string
	for _, r := range e.managedSnapshot() {
		if r.Owner != owner {
			continue
		}
		what := "set " + strings.Join(sortedKeys(r.Fields), ",") + " on"
		if r.Published {
			what = "published"
		}
		out = append(out, what+" "+r.Path+" "+r.ID)
	}
	slices.Sort(out)
	return out
}

// ManagedClearOwner removes everything an owner has set and published, whatever on-release says,
// and reconciles: uninstall and clear-managed (audit: "Values kept after uninstall").
func (e *Engine) ManagedClearOwner(ctx context.Context, a Actor, owner string) (*ManagedResult, error) {
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	_, running := e.Running()
	records := e.managedSnapshot()
	next := slices.DeleteFunc(slices.Clone(records), func(r managedRecord) bool { return r.Owner == owner })
	if len(next) == len(records) {
		return &ManagedResult{Ops: nonNilOps(nil)}, nil
	}
	en := a.entry("managed.clear")
	en.Path, en.Detail, en.Result = system.AddonPath, owner+": "+fmt.Sprint(len(records)-len(next))+" records", "success"
	return e.reconcileManaged(ctx, running, records, next, []store.AuditEntry{en}, "")
}

// AddonSecret gives an addon one of its own secrets: a secret field of a row of its own objects,
// its singleton /addon/<name> or anything under /addon/<name>/ (A-782), or a secret it set in the
// managed layer, such as a key it generated. Nothing else, so a secret the operator keeps elsewhere
// never reaches an addon (07-addons.md, Secrets). Each read is in the audit log, without the value.
func (e *Engine) AddonSecret(owner, path, selector, field string) ([]byte, error) {
	name, ok := addonName(owner)
	if !ok {
		return nil, fmt.Errorf("%s isn't an addon", owner)
	}
	o := e.reg.Object(path)
	if o == nil {
		return nil, fmt.Errorf("no object %s", path)
	}
	f := o.Field(field)
	if f == nil || !f.Secret() {
		return nil, fmt.Errorf("%s has no secret field %s", path, field)
	}
	ref := ""
	_, cfg := e.Running()
	claims := e.claimsFor(cfg)
	for _, r := range e.managedSnapshot() {
		if r.Owner != owner || r.Path != path || r.ID != selector {
			continue
		}
		// Only a reference the core issued for a value the addon wrote to this very record and
		// field, so a reference that reached the record any other way reads as nothing (A-793),
		// and only while the addon's claim on it stands: a value held under on-release=keep after
		// its grant went, or while the addon is disabled, isn't served (S-10).
		v, ok := r.Fields[field]
		if !ok || v.Str() == "" || r.Issued[field] != v.Str() || !addonHolds(claims, r, field) {
			continue
		}
		ref = v.Str()
	}
	own := "/addon/" + name
	if ref == "" && (path == own || strings.HasPrefix(path, own+"/")) {
		// The addon's own config, which only an operator writes.
		if r, ok := schema.FindRow(o, cfg, selector); ok {
			ref = r.Get(field).Str()
		}
	}
	en := store.AuditEntry{Event: "addon.secret", User: owner, Via: "addon", Path: path, Detail: selector + " " + field, Result: "denied"}
	if ref == "" || !schema.ValidSecretRef(ref) {
		e.mustAudit(en)
		return nil, fmt.Errorf("no secret of %s's at %s %s %s", name, path, selector, field)
	}
	plain, err := e.secrets.Get(ref)
	if err != nil {
		en.Result = "failed"
		e.mustAudit(en)
		return nil, err
	}
	en.Result = "success"
	e.mustAudit(en)
	return plain, nil
}

// addonHolds reports whether an owner's claim on a record's field stands and isn't frozen: the
// field it was granted, or the row it may publish.
func addonHolds(claims []schema.Claim, r managedRecord, field string) bool {
	if r.Published {
		c := publishClaim(claims, r.Owner, r.Path, r.Fields)
		return c != nil && !c.Frozen
	}
	c := claimFor(claims, r.Owner, r.Path, r.ID, field)
	return c != nil && !c.Frozen
}

// ErrAddonNotRunning is an enabled addon whose process isn't up and ready: the commit that enables
// it, one starting, waiting to start again, crash-looping or failed. As for one that isn't enabled
// (A-671), its own checks of a commit run when it starts, so its config stays editable and a bad
// one can be put right. A running addon that doesn't answer still refuses the commit.
var ErrAddonNotRunning = errors.New("the addon isn't running")

// AddonChecker asks a running addon about a commit that changes its objects: its validate call
// (audit: "Calls from the core to the addon"). It returns the addon's problems, or an error when it
// didn't answer in time, which refuses the commit.
type AddonChecker func(ctx context.Context, addon string, timeout time.Duration, changes []AddonChange, rows map[string][]map[string]any) ([]AddonProblem, error)

// AddonChange is one row of an addon's a commit adds, updates or removes, as it would be.
type AddonChange struct {
	Path string         `json:"path"`
	ID   string         `json:"id"`
	Op   string         `json:"op"`
	Row  map[string]any `json:"row,omitempty"`
}

// AddonProblem is one thing an addon's validate found.
type AddonProblem struct {
	Path, ID, Field, Message string
}

// SetAddonChecker sets who asks addons, once their sockets exist. Until then, and in tests of
// other things, nobody is asked.
func (e *Engine) SetAddonChecker(f AddonChecker) { e.addonCheck.Store(&f) }

// addonRowMap is a row as an addon sees it in a validate call: a secret field says only that it's
// set, as the addon reads its secrets through its own call.
func addonRowMap(o *schema.Object, r schema.Row) map[string]any {
	m := map[string]any{".id": r.ID}
	for _, n := range r.Names() {
		v := r.Get(n)
		if f := o.Field(n); f != nil && f.Secret() {
			m[n] = map[string]bool{"set": !v.IsZero()}
			continue
		}
		m[n] = v
	}
	return m
}

// addonProblems asks each running addon whose objects a commit changes. An addon that isn't
// running isn't asked, and the preview says so: its config is checked when it starts, as an
// operator configures an addon before enabling it.
func (e *Engine) addonProblems(ctx context.Context, diff []schema.RowDiff, target *schema.Config) []schema.Problem {
	byAddon := map[string][]schema.RowDiff{}
	for _, d := range diff {
		rest, ok := strings.CutPrefix(d.Path, "/addon/")
		if !ok {
			continue
		}
		name, _, _ := strings.Cut(rest, "/")
		byAddon[name] = append(byAddon[name], d)
	}
	if len(byAddon) == 0 {
		return nil
	}
	cp := e.addonCheck.Load()
	var out []schema.Problem
	for _, name := range sortedKeys(byAddon) {
		row, ok := addonRow(target, name)
		if !ok || !addonEnabled(row) || cp == nil || *cp == nil {
			out = append(out, schema.Problem{Severity: schema.SevNotice, Code: "N-ADDON-VALIDATE", Rule: "addon-validate", Path: "/addon/" + name,
				Message: name + " isn't running, so its own checks of this config run when it starts"})
			continue
		}
		var changes []AddonChange
		rows := map[string][]map[string]any{}
		for _, d := range byAddon[name] {
			o := e.reg.Object(d.Path)
			c := AddonChange{Path: d.Path, ID: d.ID, Op: d.Op}
			if r, ok := target.Row(d.Path, d.ID); ok && o != nil {
				c.Row = addonRowMap(o, r)
			}
			changes = append(changes, c)
		}
		for _, p := range e.reg.Paths() {
			if !strings.HasPrefix(p, "/addon/"+name+"/") {
				continue
			}
			o := e.reg.Object(p)
			list := []map[string]any{}
			for _, r := range target.Rows(p) {
				list = append(list, addonRowMap(o, r))
			}
			rows[p] = list
		}
		timeout := dur(addonField(row, "validate-timeout"))
		probs, err := (*cp)(ctx, name, timeout, changes, rows)
		if errors.Is(err, ErrAddonNotRunning) {
			// The lab's probe: its targets couldn't be set in the commit that enabled it, nor after
			// it failed to start.
			out = append(out, schema.Problem{Severity: schema.SevNotice, Code: "N-ADDON-VALIDATE", Rule: "addon-validate", Path: "/addon/" + name,
				Message: name + " is enabled and isn't running now, so its own checks of this config run when it starts"})
			continue
		}
		if err != nil {
			out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-ADDON-VALIDATE", Rule: "addon-validate", Path: "/addon/" + name,
				Message: fmt.Sprintf("%s didn't check this commit within its validate-timeout of %s: %v", name, schema.FormatDuration(timeout), err)})
			continue
		}
		for _, p := range probs {
			path := p.Path
			if path == "" {
				path = "/addon/" + name
			}
			out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-ADDON", Rule: "addon-validate", Path: path, ID: p.ID, Field: p.Field,
				Message: name + ": " + p.Message})
		}
	}
	return out
}

func dur(v schema.Value) time.Duration {
	d, _ := schema.ParseDuration(v.Str())
	return d
}

// AddonActor runs an action button of an addon's objects on the addon, over its event connection.
type AddonActor func(ctx context.Context, addon, path, action, selector string, row, args map[string]any) (map[string]any, error)

// SetAddonActor sets who runs addons' actions, once their sockets exist.
func (e *Engine) SetAddonActor(f AddonActor) { e.addonAct.Store(&f) }

func addonOfPath(path string) (string, bool) {
	rest, ok := strings.CutPrefix(path, "/addon/")
	if !ok {
		return "", false
	}
	name, _, _ := strings.Cut(rest, "/")
	return name, name != ""
}

func (e *Engine) addonAction(ctx context.Context, addon, path, action, selector string, row *schema.EffRow, args map[string]any) (map[string]any, error) {
	f := e.addonAct.Load()
	if f == nil || *f == nil {
		return nil, fmt.Errorf("%s isn't running, so it can't run %s", addon, action)
	}
	var rm map[string]any
	if row != nil {
		if o := e.reg.Object(path); o != nil {
			_, cfg := e.Running()
			if r, ok := cfg.Row(path, row.ID); ok {
				rm = addonRowMap(o, r)
			}
		}
	}
	return (*f)(ctx, addon, path, action, selector, rm, args)
}

// ClaimsOf lists the rows an owner holds claims on now, as "path id", for the managed.release
// event: a row leaving the list is a claim that ended.
func (e *Engine) ClaimsOf(owner string) []string {
	_, running := e.Running()
	seen := map[string]bool{}
	var out []string
	for _, c := range e.claimsFor(running) {
		if c.Owner != owner || c.Publish || c.SetPorts {
			continue
		}
		k := c.Path + " " + c.ID
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

// servicePath is the dynamic services' object, which a set-ports grant names (A-710).
const servicePath = "/firewall/service-list"

// serviceRow finds a service by its name or its id, as a grant's ref holds the id.
func serviceRow(c *schema.Config, sel string) (schema.Row, bool) {
	for _, r := range c.Rows(servicePath) {
		if r.ID == sel || r.Get("name").Str() == sel {
			return r, true
		}
	}
	return schema.Row{}, false
}

// addonPortsActor is who an addon's set-ports runs as: the addon, by its owner name, with the
// commit permission set-ports needs, used for nothing else.
func addonPortsActor(owner string) Actor {
	return Actor{User: owner, Via: "addon", Owner: owner, Perms: map[Perm]bool{PermCommit: true}}
}

// AddonSetPorts replaces a dynamic service's ports for an addon (A-710), with no commit, as the
// firewall's set-ports does. Only a service one of the addon's running config rows grants it
// (a set-ports grant), and whose owner the operator set to the addon. So a VPN's forwarded port
// is a service the operator's dest-nat and filter rows name with dst-service, mapping it however
// they like.
func (e *Engine) AddonSetPorts(ctx context.Context, owner, service string, ports []string) (map[string]any, error) {
	if _, ok := addonName(owner); !ok {
		return nil, fmt.Errorf("%s isn't an addon", owner)
	}
	_, running := e.Running()
	r, ok := serviceRow(running, service)
	if !ok {
		// The same answer as for a service that exists and isn't granted: the addon is told nothing of
		// the services it has no grant on.
		return nil, fmt.Errorf("service %s isn't granted to %s: none of its running config rows names it", service, owner)
	}
	granted := slices.ContainsFunc(e.claimsFor(running), func(c schema.Claim) bool {
		return c.SetPorts && c.Owner == owner && c.Path == servicePath && c.ID == r.ID
	})
	if !granted {
		return nil, fmt.Errorf("service %s isn't granted to %s: none of its running config rows names it", service, owner)
	}
	if got := r.Get("owner").Str(); got != owner {
		return nil, fmt.Errorf("service %s's owner is %q, not %s: set owner=%s on it to hand it over", r.Get("name").Str(), got, owner, owner)
	}
	if ports == nil {
		ports = []string{}
	}
	as := make([]any, len(ports))
	for i, p := range ports {
		as[i] = p
	}
	return e.RunAction(ctx, addonPortsActor(owner), servicePath, r.ID, "set-ports", map[string]any{"owner": owner, "dst-port": as})
}

// AddonClearServicePorts empties every service whose owner is the addon, for clear-managed and
// uninstall: what it set goes with the rest of what it set. A disabled addon's ports already match
// nothing, as the firewall takes them only while it runs (A-710).
func (e *Engine) AddonClearServicePorts(ctx context.Context, owner string) error {
	_, running := e.Running()
	var errs []error
	for _, r := range running.Rows(servicePath) {
		if r.Get("owner").Str() != owner {
			continue
		}
		if _, err := e.RunAction(ctx, addonPortsActor(owner), servicePath, r.ID, "set-ports", map[string]any{"owner": owner, "dst-port": []any{}}); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// setPortsProblems is E-ADDON-2 (A-710): a running addon's config row grants it set-ports on a
// service whose owner isn't the addon, so set-ports would be refused. The operator hands a
// service over by setting its owner.
func setPortsProblems(c *schema.Config, claims []schema.Claim) []schema.Problem {
	var out []schema.Problem
	for _, cl := range claims {
		if !cl.SetPorts {
			continue
		}
		r, ok := c.Row(cl.Path, cl.ID)
		if !ok || r.Get("owner").Str() == cl.Owner {
			continue
		}
		out = append(out, schema.Problem{Severity: schema.SevError, Code: "E-ADDON-2", Path: cl.Path, ID: cl.ID, Field: "owner", Rule: "set-ports-owner",
			Message: "service " + r.Get("name").Str() + " is granted to " + cl.Owner + " for its ports, so its owner must be " + cl.Owner + ": set owner=" + cl.Owner})
	}
	return out
}

// AddonNotifyURL is where an addon's webhook goes (A-717): the value an operator set in a field of
// one of the addon's own config rows, never a URL the addon names, so an addon can only tell the
// places its operator chose. It's the running config's, and an http or https URL. Also the row's
// name, for the body.
func (e *Engine) AddonNotifyURL(owner, path, selector, field string) (string, string, error) {
	name, ok := addonName(owner)
	if !ok {
		return "", "", fmt.Errorf("%s isn't an addon", owner)
	}
	if path != "/addon/"+name && !strings.HasPrefix(path, "/addon/"+name+"/") {
		return "", "", fmt.Errorf("only %s's own objects, under /addon/%s", name, name)
	}
	o := e.reg.Object(path)
	if o == nil {
		return "", "", fmt.Errorf("no object %s", path)
	}
	if f := o.Field(field); f == nil || f.Secret() {
		return "", "", fmt.Errorf("%s has no field %s to send to", path, field)
	}
	_, cfg := e.Running()
	r, ok := schema.FindRow(o, cfg, selector)
	if !ok {
		return "", "", fmt.Errorf("no row %s in %s", selector, path)
	}
	raw := r.Get(field).Str()
	if raw == "" {
		return "", "", fmt.Errorf("%s %s has no %s set", path, selector, field)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", fmt.Errorf("%s %s's %s isn't an http or https URL", path, selector, field)
	}
	rowName := r.ID
	if o.Key != "" {
		if k := r.Get(o.Key).Str(); k != "" {
			rowName = k
		}
	}
	return raw, rowName, nil
}

// AddonPublished lists the ids of the rows an addon has published under a path, in the order they were
// kept. Only the caller's own: the owner is the addon's, taken from its socket, so no addon can ask
// for another's entries however it spells the path (A-2490).
func (e *Engine) AddonPublished(owner, path string) ([]string, error) {
	if _, ok := addonName(owner); !ok {
		return nil, fmt.Errorf("%s isn't an addon", owner)
	}
	ids := []string{}
	for _, r := range e.managedSnapshot() {
		if r.Owner == owner && r.Published && r.Path == path {
			ids = append(ids, r.ID)
		}
	}
	return ids, nil
}

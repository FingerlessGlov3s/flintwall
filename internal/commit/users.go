package commit

import (
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/auth"
	"flintwall.org/flintwall/internal/login"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/ipcfg"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
	"flintwall.org/flintwall/internal/schema/system"
)

// Permissions beyond read, write, commit, rollback, safe-mode and backup-secrets, as
// /system/user/group lists them (A-138).
const (
	PermShell     Perm = "shell"
	PermTools     Perm = "tools"
	PermCapture   Perm = "capture"
	PermReboot    Perm = "reboot"
	PermUserAdmin Perm = "user-admin"
	// PermAddon installs, upgrades, reverts, removes, restarts and clears addons (A-138, M9).
	PermAddon Perm = "addon"
	// PermUpdate installs, keeps, reverts, retries and cancels an update, and trusts and distrusts
	// an operator's release key. A check and a read of status need only read (A-138).
	PermUpdate Perm = "update"
	// PermDNSRaw sets the resolver's custom text, which is root-level (A-2060).
	PermDNSRaw Perm = "dns-raw"
)

// ActorFor decides who a local socket's peer is (A-146). Root is the administrator, as the
// image and the first config use it. A Flintwall user gets their group's permissions and
// path rules, from the running config, so a change of group applies at the next request,
// in open sessions too. A disabled user gets nothing.
//
// The peer is matched to a user by name and by uid: the uid the allocation gave that user must be the
// peer's (A-1496), so a process of an image account that shares a user's name is not that user. A
// local account that is neither root nor a Flintwall user gets nothing and is refused (A-1547):
// Actor.Refused says why, for the API to answer and audit.
func (e *Engine) ActorFor(name string, uid int) Actor {
	if uid == 0 {
		return Actor{User: name, Via: "api", Perms: AllPerms()}
	}
	_, cfg := e.Running()
	var eff *schema.Effective
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() != name {
			continue
		}
		if eff == nil {
			eff = e.allocatedView(cfg)
		}
		if want, ok := eff.ID(schema.PoolUID, r.ID); !ok || int(want) != uid {
			// The name is a user's, and the process is not that user's account.
			return e.refusedPeer(name, uid, "the account is not the Flintwall user of that name")
		}
		return userActor(cfg, name, r)
	}
	return e.refusedPeer(name, uid, "the account is neither root nor a Flintwall user")
}

// ActorForSession is the actor of a Flintwall user who logged in over the web: there is no local
// process to match a uid against, as the web process vouches for the login. The rights are the
// group's, read at each request like ActorFor's. A name that is not a user's gets nothing.
func (e *Engine) ActorForSession(name string) Actor {
	_, cfg := e.Running()
	for _, r := range cfg.Rows(system.UserPath) {
		if r.Get("name").Str() == name {
			return userActor(cfg, name, r)
		}
	}
	return Actor{User: name, Via: "api", Perms: map[Perm]bool{}, Allow: func(string, string) bool { return false }}
}

// userActor is a user's rights: their group's permissions and path rules.
func userActor(cfg *schema.Config, name string, r schema.Row) Actor {
	a := Actor{User: name, Via: "api", Perms: map[Perm]bool{}}
	a.Group = r.Get("group").Str()
	if r.Get("disabled").Bool() {
		a.Allow = func(string, string) bool { return false }
		return a
	}
	g, ok := auth.Resolve(cfg, a.Group)
	if !ok {
		a.Allow = func(string, string) bool { return false }
		return a
	}
	a.Perms[PermRead] = true // a path rule decides where
	if slices.ContainsFunc(g.Rules, func(r auth.Rule) bool { return slices.Contains(r.Verbs, auth.Write) }) {
		a.Perms[PermWrite] = true
	}
	for p, on := range g.Perms {
		if on {
			a.Perms[Perm(p)] = true
		}
	}
	a.Allow = func(path, verb string) bool { return g.Check(path, verb).Allowed }
	a.AllowPlain = func(path, verb string) bool { return g.CheckRules(path, verb).Allowed }
	return a
}

// refusedPeer is the actor of a local account that is not who it says: nothing is allowed.
func (e *Engine) refusedPeer(name string, uid int, why string) Actor {
	return Actor{User: name, Via: "api", UID: uid, Perms: map[Perm]bool{}, Refused: why,
		Allow: func(string, string) bool { return false }}
}

// requirePath checks a permission, and for read and write the path rule too.
func (a Actor) requirePath(p Perm, path string) error {
	if err := a.require(p, path); err != nil {
		return err
	}
	if a.Allow == nil || path == "" || (p != PermRead && p != PermWrite) {
		return nil
	}
	if !a.Allow(path, string(p)) {
		why := fmt.Sprintf("user %q's group doesn't allow %s on %s", a.User, p, path)
		if p == PermWrite && strings.HasPrefix(path, system.UserPath) {
			why += ": that needs the user-admin permission"
		}
		return refuse(ErrForbidden, "E-PERM", "permission", path, why)
	}
	return nil
}

// CanRead reports whether the actor may read a path, for surfaces that hide what can't be
// read: a menu the user can't read isn't in completion, help or print.
func (a Actor) CanRead(path string) bool { return a.requirePath(PermRead, path) == nil }

// CanWrite is the same for writing.
func (a Actor) CanWrite(path string) bool { return a.requirePath(PermWrite, path) == nil }

// sshReach are the SSH service's fields whose change alters how management is reached
// (A-128), with address-family (A-317) and root-login (A-300).
// webReach is what decides who reaches the web and API services.
var webReach = []string{"disabled", "port", "listen-address", "allowed-from", "address-family"}

var sshReach = []string{"disabled", "port", "listen-address", "allowed-from", "password-auth", "password-auth-from", "address-family", "root-login"}

const zonePath = "/firewall/zone"

// managementChanges lists why a commit changes how management is reached, or nothing. A
// commit with any reason needs a confirm, so a wrong one reverts by itself (A-121, A-128).
func (e *Engine) managementChanges(prev, next *schema.Config, a Actor, problems []schema.Problem) []string {
	var why []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			why = append(why, s)
		}
	}
	// Interfaces in a zone that grants management, before or after.
	mgmtIfs := map[string]bool{}
	zones := map[string][2]schema.Row{}
	for i, cfg := range []*schema.Config{prev, next} {
		for _, z := range cfg.Rows(zonePath) {
			pair := zones[z.ID]
			pair[i] = z
			zones[z.ID] = pair
			if len(firewall.ZoneManagement(z)) > 0 && !z.Get("disabled").Bool() {
				for _, it := range z.Get("interfaces").Items() {
					mgmtIfs[it.Str()] = true
				}
			}
		}
	}
	ids := make([]string, 0, len(zones))
	for id := range zones {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		pair := zones[id]
		was, now := pair[0], pair[1]
		grants := len(firewall.ZoneManagement(was)) > 0 || len(firewall.ZoneManagement(now)) > 0
		if !grants {
			continue
		}
		name := now.Get("name").Str()
		if name == "" {
			name = was.Get("name").Str()
		}
		for _, f := range []string{"interfaces", "management", "role", "management-src-alias", "disabled", "name"} {
			if was.Get(f) != now.Get(f) {
				add(fmt.Sprintf("zone %s, which grants management: %s", name, f))
			}
		}
	}
	// Addresses on those interfaces.
	addrs := map[string][2]schema.Row{}
	for i, cfg := range []*schema.Config{prev, next} {
		for _, r := range ipfam.Addresses(cfg) {
			pair := addrs[r.ID]
			pair[i] = r
			addrs[r.ID] = pair
		}
	}
	ids = ids[:0]
	for id := range addrs {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		pair := addrs[id]
		if pair[0].Equal(pair[1]) {
			continue
		}
		for _, r := range pair {
			if in := r.Get("interface").Str(); in != "" && mgmtIfs[in] {
				add("an address on " + in + ", in a zone that grants management")
			}
		}
	}
	// Who keeps the management port's address and default routes (A-5134).
	if ipcfg.MgmtFromIsConfig(prev) != ipcfg.MgmtFromIsConfig(next) {
		add("/ip/settings " + ipcfg.ManagementFrom)
	}
	// A default route out of one of those interfaces: the way back to a management client beyond its
	// gateway, its distance and its check (A-5134).
	for _, why := range mgmtDefaultChanges(prev, next, mgmtIfs) {
		add(why)
	}
	// The SSH service.
	was, _ := prev.Row(system.SSHServicePath, schema.SingletonID)
	now, _ := next.Row(system.SSHServicePath, schema.SingletonID)
	for _, f := range sshReach {
		// Unset is the default: setting a field to its default changes nothing.
		before, after := was.Get(f), now.Get(f)
		if before.IsZero() {
			before = system.Default(&system.SSHService, f)
		}
		if after.IsZero() {
			after = system.Default(&system.SSHService, f)
		}
		if before != after {
			add("/system/service/ssh " + f)
		}
	}
	// The service a web session or a token reaches the box by: a commit from one that changes who
	// reaches it, or where, asks for a confirm, as one that changes sshd does for an SSH session
	// Only the actor's own channel: an administrator on SSH changing the web service is not
	// at risk of cutting themselves off.
	if s, ok := e.sessionPathOf(a); ok && (s.Via == "web" || s.Via == "api") {
		path, obj := system.WebServicePath, &system.WebService
		if s.Via == "api" {
			path, obj = system.APIServicePath, &system.APIService
		}
		was, _ := prev.Row(path, schema.SingletonID)
		now, _ := next.Row(path, schema.SingletonID)
		for _, f := range webReach {
			before, after := was.Get(f), now.Get(f)
			if before.IsZero() {
				before = system.Default(obj, f)
			}
			if after.IsZero() {
				after = system.Default(obj, f)
			}
			if before != after {
				add(path + " " + f)
			}
		}
	}
	// The committing user's own allowed-address.
	for _, cfg := range []*schema.Config{prev} {
		for _, u := range cfg.Rows(system.UserPath) {
			if u.Get("name").Str() != a.User || a.User == "" {
				continue
			}
			n, ok := next.Row(system.UserPath, u.ID)
			if !ok || n.Get("allowed-address") != u.Get("allowed-address") || n.Get("disabled") != u.Get("disabled") ||
				n.Get("name") != u.Get("name") {
				add("your own user " + a.User + ": allowed-address, disabled or name")
			}
		}
	}
	for _, p := range problems {
		if p.Code == "W-FW-38" {
			add("W-FW-38: it may block your current session")
		}
	}
	return why
}

// mgmtDefaultChanges names each default route, added, removed or changed between running and the
// candidate, whose gateway is on, or names, an interface in a zone that grants management (A-5134). The
// interface a gateway address is on is read from each config's own addresses.
func mgmtDefaultChanges(prev, next *schema.Config, mgmtIfs map[string]bool) []string {
	routes := map[string][2]schema.Row{}
	for i, cfg := range []*schema.Config{prev, next} {
		for _, r := range ipfam.Routes(cfg) {
			pair := routes[r.ID]
			pair[i] = r
			routes[r.ID] = pair
		}
	}
	ids := make([]string, 0, len(routes))
	for id := range routes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var out []string
	for _, id := range ids {
		pair := routes[id]
		what := "a default route "
		if pair[0].Equal(pair[1]) {
			// The row is as it was: only a change of what its check probes can still cost the way back (N1).
			if pair[1].ID == "" || !checkProbeChanged(prev, next, pair[1].Get("check").Str()) {
				continue
			}
			what = "the check of a default route "
		}
		for i, r := range pair {
			if r.ID == "" {
				continue
			}
			dst, err := netip.ParsePrefix(r.Get("dst-address").Str())
			if err != nil || dst.Bits() != 0 {
				continue
			}
			cfg := prev
			if i == 1 {
				cfg = next
			}
			via, unknown := "", ""
			for _, it := range r.Get("gateway").Items() {
				in := routing.InterfaceOf(cfg, it.Str())
				if in != "" && mgmtIfs[in] {
					via = in
				} else if in == "" {
					unknown = it.Str()
				}
			}
			if via != "" {
				out = append(out, what+dst.String()+" out of "+via+", in a zone that grants management")
				break
			}
			// A gateway no row of the config places on an interface may be on the management port, as on a
			// box whose port's address is still the boot's (management-from=boot): asked for, fail closed.
			if unknown != "" && len(mgmtIfs) > 0 {
				out = append(out, what+dst.String()+" through "+unknown+", which no address in the config places on an interface, so it may leave by the management port")
				break
			}
		}
	}
	return out
}

// checkTiming is what a /routing/check may change without the check proving something else or its route
// being at risk: its timing, thresholds and what it reports. Anything else about a check is what it
// probes, or whether it runs.
var checkTiming = []string{"name", "interval", "timeout", "fail-threshold", "recover-threshold", "window", "hold-down",
	"startup-delay", "packet-interval", "loss-threshold", "latency-threshold", "jitter-threshold", "down-when", "up-when",
	"initial-state", "flush-on-withdraw", "event"}

// checkProbeChanged says whether the check a route names differs between running and the candidate in
// anything but timing: its targets, its path, what it sends, or being disabled. A check that comes or
// goes with the route is the route row's own change.
func checkProbeChanged(prev, next *schema.Config, id string) bool {
	if id == "" {
		return false
	}
	was, ok1 := prev.Row("/routing/check", id)
	now, ok2 := next.Row("/routing/check", id)
	if !ok1 || !ok2 {
		return false
	}
	names := map[string]bool{}
	for _, n := range was.Names() {
		names[n] = true
	}
	for _, n := range now.Names() {
		names[n] = true
	}
	for n := range names {
		if !slices.Contains(checkTiming, n) && was.Get(n) != now.Get(n) {
			return true
		}
	}
	return false
}

// confirmProblem is E-CONFIRM-1.
func confirmProblem(why []string, sev schema.Severity) schema.Problem {
	return schema.Problem{Severity: sev, Code: "E-CONFIRM-1", Rule: "confirm-required", Path: "/commit", Field: "confirm",
		Message: "this commit changes how management is reached (" + strings.Join(why, "; ") +
			"), so it needs a confirm: commit with a confirm time such as 5m, then confirm the commit once you're still in"}
}

// sshMaxSessions is /system/service/ssh max-sessions, from the running config.
func (e *Engine) sshMaxSessions() int {
	_, cfg := e.Running()
	r, _ := cfg.Row(system.SSHServicePath, schema.SingletonID)
	if v := r.Get("max-sessions"); !v.IsZero() {
		return int(v.Int())
	}
	return int(system.Default(&system.SSHService, "max-sessions").Int())
}

// sessionRows is /system/user/session: the engine's own table.
func (e *Engine) sessionRows() []map[string]any {
	e.guardMu.Lock()
	defer e.guardMu.Unlock()
	holder := ""
	if e.guard.Safe != nil {
		holder = e.guard.Safe.OwnerSession
	}
	out := make([]map[string]any, 0, len(e.sessions))
	for _, s := range e.sessions {
		row := map[string]any{
			"id": s.ID, "name": s.ID, "user": s.User, "group": s.Group, "via": s.Via, "key": s.Key,
			"started": schema.FormatTime(s.Started), "last-active": schema.FormatTime(s.LastActive),
			"parent": s.Parent, "safe-mode": s.ID == holder, "commit-mode": commitModeOf(s),
		}
		// Left out when it did not come from an address, as the console did not.
		if a, err := login.ParseSource(s.Source); err == nil {
			row["address"] = a.String()
		}
		if a, err := login.ParseSource(s.LoginSource); err == nil {
			row["login-address"] = a.String()
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["started"].(string)+out[i]["id"].(string) < out[j]["started"].(string)+out[j]["id"].(string)
	})
	return out
}

// AuditPeerRefused records that a local account was refused on the socket (A-1547), at most once a
// minute for each account, so a process that keeps knocking can't fill the log.
func (e *Engine) AuditPeerRefused(a Actor) {
	key := fmt.Sprintf("%s/%d", a.User, a.UID)
	e.refusedMu.Lock()
	if e.refusedAt == nil {
		e.refusedAt = map[string]time.Time{}
	}
	now := e.now()
	if last, ok := e.refusedAt[key]; ok && now.Sub(last) < time.Minute {
		e.refusedMu.Unlock()
		return
	}
	e.refusedAt[key] = now
	e.refusedMu.Unlock()
	en := a.entry("auth.refused")
	en.Result, en.Detail = "denied", fmt.Sprintf("uid %d: %s", a.UID, a.Refused)
	e.mustAudit(en)
}

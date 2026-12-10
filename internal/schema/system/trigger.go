package system

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
)

// Paths of the trigger objects (15-triggers.md, settings/triggers.md).
const (
	TriggerPath          = "/system/trigger"
	TriggerConditionPath = "/system/trigger/condition"
	TriggerActionPath    = "/system/trigger/action"
	// TriggerOwnerPrefix starts a trigger's managed-layer owner: trigger:<name>.
	TriggerOwnerPrefix = "trigger:"
)

// IsRoutePath says p is an object a route condition names, with dst-address and routing-table: a route table of
// the destination's family (A-5217).
func IsRoutePath(p string) bool { return ipfam.IsRoutePath(p) }

var (
	triggerName = schema.Matching(32, `^[A-Za-z0-9_-]{1,32}$`, "must be 1 to 32 letters, digits, dashes and underscores")
	objectName  = schema.Matching(256, `^/[a-z0-9][a-z0-9/_-]*(/[A-Za-z0-9._:@-]+)?$`, "must be an object's path and a row's name, such as /interface/pppoe-client/wan0").WithSample("/interface/pppoe-client/wan0")
	numberOrDur = schema.Matching(32, `^-?[0-9]+(\.[0-9]+)?([a-z]{1,2})?$`, "must be a number, or a duration such as 3m").WithSample("3m")
	webhookURL  = schema.Matching(2048, `^https?://[^\s]+$`, "must be an http:// or https:// URL").WithSample("https://example.org/hook")
	headerLine  = schema.Matching(1024, `^[A-Za-z0-9-]{1,64}: [^\r\n]*$`, "must be a header as name: value").WithSample("X-Example: 1")
	connMatch   = schema.Matching(128, `^[a-z][a-z0-9-]{0,31}=[^\s]{1,95}$`, "must be a /firewall/connection match as field=value, such as src-address=192.0.2.10").WithSample("src-address=192.0.2.10")
	logLevel    = schema.Enum("debug", "info", "notice", "warn", "error")
)

// HoldPaths are the objects an enable or disable action can hold, with the audit's additions:
// interfaces brought up on failover.
var HoldPaths = []string{"/firewall/rule", "/firewall/nat", "/firewall/mangle", "/ip/route", "/ipv6/route", "/routing/rule", "/routing/check",
	"/routing/bgp/peer", "/interface/pppoe-client", "/interface/l2tp-client", "/interface/wireguard", "/interface/wireguard/peer"}

func tst(name, help string) schema.StatusField {
	return schema.StatusField{Name: name, Type: schema.String(4096), Help: help}
}

// Trigger is a trigger: conditions, and what follows while it's active and each time it changes.
var Trigger = schema.Object{
	Path: TriggerPath, Title: "Triggers", Kind: schema.Collection, Key: "name",
	Help: "Watches status values and acts when they change: holds objects enabled or disabled while active, and sends a webhook, a log line, an alarm, an addon event or a connection kill on each change. Firing makes no commit. Whoever changes when a trigger with a hold or kill acts (its disabled, match or timing, its conditions, or which trigger an action belongs to), or fires a kill, needs what the hold or kill needs directly: write on the held object, or commit and write on /firewall/connection.",
	Fields: []schema.Field{
		{Name: "name", Type: triggerName, Required: true, Impact: live, Group: "General", Help: "The trigger's name, which its conditions and actions refer to."},
		{Name: "comment", Type: schema.String(255), Impact: live, Group: "General", Help: "A note for operators. Has no effect."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: "General", Help: "A disabled trigger holds nothing, so the objects it held return to their config value."},
		{Name: "match", Type: schema.Enum("any", "all"), Default: "any", Impact: live, Group: "General", Help: "any: the trigger is active when at least one of its conditions is true. all: only when every condition is true."},
		{Name: "activate-after", Type: schema.Duration(0, time.Hour), Default: "0s", Impact: live, Group: "Timing", Help: "The conditions must stay true this long before the trigger activates, to ignore brief blips. 0s activates at once."},
		{Name: "clear-after", Type: schema.Duration(0, time.Hour), Default: "30s", Impact: live, Group: "Timing", Help: "The conditions must stay false this long before the trigger clears, so a flapping value does not toggle it."},
		{Name: "boot-grace", Type: schema.Duration(0, 30*time.Minute), Default: "60s", Impact: live, Group: "Timing", Help: "For this long after the control plane starts the conditions count as unknown, and objects the trigger held stay as they were, so a reboot does not cause a false change."},
		{Name: "fire-at-boot", Type: schema.Bool, Default: false, Impact: live, Group: "Timing", Help: "Run the on-activate actions if the conditions are already true when boot-grace ends. Off treats that as no change."},
		{Name: "max-changes-per-hour", Type: schema.Int(1, 3600), Default: 20, Impact: live, Group: "Timing", Help: "The most state changes allowed in an hour. Above this the trigger stops changing state (held-by-limit) and raises an alarm."},
	},
	Status: []schema.StatusField{
		schema.StatusField{Name: "state", Type: schema.StateWords("clear=off,active=ok,pending-activate=warning,pending-clear=warning,unknown=unknown,held-by-limit=warning"), Help: "The trigger's state: clear, active, pending-activate (waiting out activate-after), pending-clear (waiting out clear-after), unknown (within boot-grace) or held-by-limit (over max-changes-per-hour)."},
		schema.StatusField{Name: "since", Type: schema.Time, Help: "When the trigger entered its current state."},
		tst("matched-conditions", "Which conditions are true now."),
		tst("unread-conditions", "Conditions whose value could not be read, did not fit its type or is not known now, with why. Such a condition keeps the answer it had, so the trigger holds its state; it is not read as absent. Empty when every value was read."),
		schema.StatusField{Name: "last-activated", Type: schema.Time, Help: "When the trigger last became active. Kept across restarts."},
		schema.StatusField{Name: "last-cleared", Type: schema.Time, Help: "When the trigger last cleared. Kept across restarts."},
		tst("changes-last-hour", "State changes in the last hour."),
		tst("objects-held", "The objects the trigger holds now and how (enabled or disabled), which override their configured value while it is active."),
		tst("queued-deliveries", "Webhooks waiting to be sent."),
	},
	Actions: []schema.Action{
		{Name: "test", Needs: "read", ReadOnly: true, Scope: schema.ScopeRow, Help: "Evaluate the conditions now and show what the trigger would do, without doing it. A condition's reading is shown only where you may read the object it watches, and is withheld otherwise."},
		{Name: "fire", Impact: schema.ImpactDisrupts, Scope: schema.ScopeRow, Help: "Run one of its one-shot actions now, for real, such as to check a webhook. It does not change the trigger's state.", Args: []schema.Field{
			{Name: "action", Type: schema.String(64), Required: true, Help: "The id of the /system/trigger/action row to run."}}},
	},
}

// TriggerCondition is one status value a trigger watches.
var TriggerCondition = schema.Object{
	Path: TriggerConditionPath, Title: "Trigger conditions", Kind: schema.Collection,
	Help:     "One status value of one object. Only fields the schema marks watchable can be watched.",
	Validate: checkCondition,
	Fields: []schema.Field{
		{Name: "trigger", Type: schema.Ref(TriggerPath), Required: true, Impact: live, Group: "General", Help: "The trigger this condition belongs to."},
		{Name: "object", Type: objectName, Required: true, Impact: live, Group: "General", Help: "The object watched, as path and name, such as /interface/pppoe-client/wan0, or /ip/route or /ipv6/route (then dst-address and via-interface say which route)."},
		{Name: "field", Type: schema.String(64), Impact: live, Group: "General", Help: "The status field watched, which the schema must mark watchable. Empty is state, or status where the object has no state."},
		{Name: "state", Type: schema.String(128), Impact: live, Group: "Match", Help: "The value to match, ! to negate, not case sensitive. absent matches an object that isn't there now, such as a PPP interface between sessions."},
		{Name: "above", Type: numberOrDur, Impact: live, Group: "Match", Help: "True when the field is above this number or duration. An absent object is false. Use instead of state."},
		{Name: "below", Type: numberOrDur, Impact: live, Group: "Match", Help: "True when the field is below this number or duration. Use instead of state."},
		{Name: "clear-above", Type: numberOrDur, Impact: live, Group: "Match", Help: "Once true through above, false only at or below this, so a value near the line doesn't flap it. Empty is above."},
		{Name: "clear-below", Type: numberOrDur, Impact: live, Group: "Match", Help: "Once true through below, false only at or above this. Empty is below."},
		{Name: "dst-address", Type: schema.Prefix, Impact: live, Group: "Route", Help: "For object /ip/route or /ipv6/route: the destination prefix whose active route is watched, of that table's family."},
		{Name: "routing-table", Type: schema.String(64), Default: "main", Impact: live, Group: "Route", Help: "For object /ip/route or /ipv6/route: the routing table of that route."},
		{Name: "via-interface", Type: schema.String(16), Impact: live, Group: "Route", Help: "For object /ip/route or /ipv6/route: an interface that must be one of the active route's next hops (any of them, for a route with several), or ! before it to need that it is none. With no active route only a negated one is true."},
		{Name: "comment", Type: schema.String(255), Impact: live, Group: "General", Help: "A note for operators. Has no effect."},
	},
}

// TriggerAction is what a trigger does.
var TriggerAction = schema.Object{
	Path: TriggerActionPath, Title: "Trigger actions", Kind: schema.Collection,
	Help:     "What a trigger does. enable and disable hold an object while the trigger is active, and undo themselves on clear. Every other type runs once on each change.",
	Validate: checkAction,
	GrantsIn: actionGrants,
	// The held object is what an enable or disable action is about, so the list shows it beside the type.
	ListColumns: []string{"trigger", "type", "when", "object"},
	Fields: []schema.Field{
		{Name: "trigger", Type: schema.Ref(TriggerPath), Required: true, Impact: live, Group: "General", Help: "The trigger this action belongs to."},
		{Name: "when", Type: schema.Enum("while-active", "on-activate", "on-clear"), Required: true, Impact: live, Group: "General", Help: "When it runs. enable and disable must be while-active; every other type is on-activate or on-clear."},
		{Name: "type", Type: schema.Enum("enable", "disable", "webhook", "log", "alarm", "kill-connections", "addon-event"), Required: true, Impact: live, Group: "General", Help: "What it does: enable or disable an object, send a webhook, write a log line, raise an alarm, kill connections, or send an event to addons."},
		{Name: "object", Type: objectName, Impact: live, Group: "Hold", Help: "For enable and disable: the object to hold, as path and name. The trigger overrides the object's disabled value while it is active. Whoever adds or changes the action needs write on that object's path, as for changing its disabled field; kill-connections needs what killing connections directly needs."},
		{Name: "url", Type: webhookURL, Impact: live, Group: "Webhook", Help: "The webhook URL. It must be https unless allow-http is on. Anything in it, such as a token in the path or a password before the host name, is plain configuration: it is shown in reads, diffs, history, exports and support bundles. Put a credential in auth instead."},
		{Name: "allow-http", Type: schema.Bool, Default: false, Impact: live, Group: "Webhook", Help: "Allow an http:// URL, which sends the webhook, and any auth, unencrypted."},
		{Name: "method", Type: schema.Enum("POST", "PUT", "GET"), Default: "POST", Impact: live, Group: "Webhook", Help: "The HTTP method."},
		{Name: "headers", Type: schema.List(headerLine, 32), Impact: live, Group: "Webhook", Help: "Extra request headers, each as name: value. They are plain configuration, shown in reads, diffs, history, exports and support bundles, so do not put a credential in one: an Authorization header goes in auth, which is a secret."},
		{Name: "auth", Type: schema.Secret, Impact: live, Group: "Webhook", Help: "Sent as the Authorization header, such as Bearer and a token. Never logged or shown."},
		{Name: "hmac-secret", Type: schema.Secret, Impact: live, Group: "Webhook", Help: "Signs each delivery: an HMAC-SHA256 over the timestamp, a dot and the body, in a header beside the timestamp, so a receiver can refuse a forged or replayed one."},
		{Name: "body", Type: schema.String(8192), Impact: live, Group: "Webhook", Help: "A template with {identity}, {trigger}, {state}, {time} and {conditions}, each escaped for content-type. Empty is JSON of those fields."},
		{Name: "content-type", Type: schema.String(128), Default: "application/json", Impact: live, Group: "Webhook", Help: "The body's type, which also says how placeholders are escaped."},
		{Name: "timeout", Type: schema.Duration(time.Second, time.Minute), Default: "10s", Impact: live, Group: "Webhook", Help: "How long one delivery attempt may take before it counts as failed."},
		{Name: "retry-for", Type: schema.Duration(0, 24*time.Hour), Default: "1h", Impact: live, Group: "Webhook", Help: "Failed deliveries retry with backoff for this long, kept across a reboot, as the WAN may be what's down."},
		{Name: "verify-tls", Type: schema.Bool, Default: true, Impact: live, Group: "Webhook", Help: "Check the server's certificate. Turning it off makes the webhook open to interception."},
		{Name: "allow-local", Type: schema.Bool, Default: false, Impact: live, Group: "Webhook", Help: "Allow the webhook to go to the box itself: loopback or one of its own addresses, such as an addon's receiver. Off refuses it, whether the URL names the address or a name resolves to it."},
		{Name: "message", Type: schema.String(1024), Impact: live, Group: "Log", Help: "For log and alarm: the text. Empty makes one from the trigger and its state."},
		{Name: "level", Type: logLevel, Default: "warn", Impact: live, Group: "Log", Help: "For log: the level the line is written at."},
		{Name: "connection-match", Type: schema.List(connMatch, 16), Impact: live, Group: "Connections", Help: "For kill-connections: which connections to kill, as field=value in the way /firewall/connection's kill action matches them."},
		{Name: "event", Type: schema.String(256), Impact: live, Group: "Addon", Help: "For addon-event: the text sent to addons subscribed to trigger.addon-event."},
	},
	Status: []schema.StatusField{
		schema.StatusField{Name: "last-run", Type: schema.Time, Help: "When it last ran."},
		tst("last-result", "What happened: for a webhook, the HTTP status or the error."),
		schema.StatusField{Name: "deliveries-pending", Type: schema.Gauge("count"), Help: "Deliveries of this action's webhook that are still waiting to be sent."},
	},
}

// TriggerObjects are the trigger objects, for the registry.
var TriggerObjects = []*schema.Object{&Trigger, &TriggerCondition, &TriggerAction}

func checkCondition(c *schema.RowCheck) {
	r := c.Row
	numeric := !r.Get("above").IsZero() || !r.Get("below").IsZero()
	route := !r.Get("dst-address").IsZero() || !r.Get("via-interface").IsZero()
	switch {
	case route && !IsRoutePath(r.Get("object").Str()):
		c.Error("E-TRIG-ROUTE", "dst-address", "trigger-route", "dst-address and via-interface are for object=/ip/route or /ipv6/route")
	case IsRoutePath(r.Get("object").Str()) && (r.Get("dst-address").IsZero() || r.Get("via-interface").IsZero()):
		c.Error("E-TRIG-ROUTE", "dst-address", "trigger-route", "a route condition needs dst-address and via-interface")
	case IsRoutePath(r.Get("object").Str()) && ipfam.RoutePathFor(r.Get("dst-address").Str()) != r.Get("object").Str():
		c.Error("E-TRIG-ROUTE", "dst-address", "trigger-route", "dst-address must be of the family of the table the condition names: an IPv4 route is in /ip/route and an IPv6 one in /ipv6/route")
	case !route && !numeric && r.Get("state").IsZero():
		c.Error("E-TRIG-MATCH", "state", "trigger-match", "a condition needs state, above or below")
	case numeric && !r.Get("state").IsZero():
		c.Error("E-TRIG-MATCH", "state", "trigger-match", "state can't be used with above or below")
	}
	if !r.Get("clear-above").IsZero() && r.Get("above").IsZero() {
		c.Error("E-TRIG-MATCH", "clear-above", "trigger-match", "clear-above needs above")
	}
	if !r.Get("clear-below").IsZero() && r.Get("below").IsZero() {
		c.Error("E-TRIG-MATCH", "clear-below", "trigger-match", "clear-below needs below")
	}
}

func checkAction(c *schema.RowCheck) {
	r := c.Row
	typ, when := r.Get("type").Str(), r.Get("when").Str()
	hold := typ == "enable" || typ == "disable"
	if hold != (when == "while-active") {
		c.Error("E-TRIG-WHEN", "when", "trigger-when", "enable and disable are while-active, and everything else is on-activate or on-clear: a hold that undid itself on one edge would be left stuck by a missed event")
	}
	need := map[string]string{"enable": "object", "disable": "object", "webhook": "url", "kill-connections": "connection-match", "addon-event": "event"}
	if f := need[typ]; f != "" && r.Get(f).IsZero() {
		c.Error("E-REQUIRED", f, "required", f+" is needed for type="+typ)
	}
	if typ == "webhook" && strings.HasPrefix(r.Get("url").Str(), "http://") && !r.Get("allow-http").Bool() {
		c.Error("E-TRIG-HTTP", "url", "trigger-http", "an http:// URL needs allow-http=yes: the body and any token go unencrypted")
	}
	if hold {
		p, _ := SplitObject(r.Get("object").Str())
		if !slices.Contains(HoldPaths, p) {
			c.Error("E-TRIG-OBJECT", "object", "trigger-object", "enable and disable hold one of "+strings.Join(HoldPaths, ", "))
		}
	}
}

// SplitObject splits a condition's or action's object into a path and a row's name. A route table stands
// alone, as routes have no names.
func SplitObject(s string) (path, name string) {
	if IsRoutePath(s) {
		return s, ""
	}
	i := strings.LastIndex(s, "/")
	if i <= 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

// TriggerOwner is a trigger's managed-layer owner.
func TriggerOwner(name string) string { return TriggerOwnerPrefix + name }

// triggerOf finds an action's or condition's trigger row.
func triggerOf(c *schema.Config, r schema.Row) (schema.Row, bool) {
	return c.Row(TriggerPath, r.Get("trigger").Str())
}

// actionGrants gives an enabled trigger an overlay claim on the disabled field of each object its
// enable and disable actions hold: the effective value while it's active, with the field still the
// operator's to edit (03, the managed layer).
func actionGrants(r schema.Row, c *schema.Config) []schema.Claim {
	typ := r.Get("type").Str()
	if typ != "enable" && typ != "disable" {
		return nil
	}
	tr, ok := triggerOf(c, r)
	if !ok || tr.Get("disabled").Bool() {
		return nil
	}
	path, id, ok := ResolveRow(c, r.Get("object").Str())
	if !ok {
		return nil
	}
	return []schema.Claim{{Owner: TriggerOwner(tr.Get("name").Str()), Path: path, ID: id, Fields: []string{"disabled"}, Overlay: true, OnRelease: schema.ReleaseClear}}
}

// ResolveRow finds the row an object string names, by its key or id.
func ResolveRow(c *schema.Config, object string) (path, id string, ok bool) {
	path, name := SplitObject(object)
	if name == "" {
		return "", "", false
	}
	for _, row := range c.Rows(path) {
		if row.ID == name {
			return path, row.ID, true
		}
	}
	for _, row := range c.Rows(path) {
		if row.Get("name").Str() == name || row.Get("default-name").Str() == name {
			return path, row.ID, true
		}
	}
	return "", "", false
}

// TriggerLint checks triggers as a whole: each has conditions and actions; conditions name
// objects and watchable fields that exist; actions name objects that exist; no cycle between what
// triggers hold and what they watch; no two holding one object both ways; and a warning for a hold
// that can open the firewall.
func TriggerLint(c *schema.LintCheck) {
	cfg := c.Config
	conds := map[string]int{}
	acts := map[string]int{}
	names := map[string]string{}
	for _, t := range cfg.Rows(TriggerPath) {
		names[t.ID] = t.Get("name").Str()
	}
	var holds []holdRef
	var watches []watchRef
	for _, r := range cfg.Rows(TriggerConditionPath) {
		if r.Get("disabled").Bool() {
			continue
		}
		tid := r.Get("trigger").Str()
		conds[tid]++
		obj := r.Get("object").Str()
		path, name := SplitObject(obj)
		o := c.Registry.Object(path)
		bad := func(msg string) {
			c.Error(schema.Problem{Code: "E-TRIG-WATCH", Path: TriggerConditionPath, ID: r.ID, Field: "object", Rule: "trigger-watch", Message: msg})
		}
		if o == nil {
			bad(fmt.Sprintf("there's no object %s", path))
			continue
		}
		if IsRoutePath(path) {
			watches = append(watches, watchRef{names[tid], obj})
			continue
		}
		if name == "" && o.Kind != schema.Singleton {
			bad(fmt.Sprintf("%s needs a row's name, as %s/<name>", obj, path))
			continue
		}
		if _, _, ok := ResolveRow(cfg, obj); !ok && o.Kind != schema.Singleton && !o.View {
			bad(fmt.Sprintf("there's no row %s at %s", name, path))
			continue
		}
		field := r.Get("field").Str()
		if field == "" {
			field = DefaultWatchField(o)
		}
		var sf *schema.StatusField
		for i := range o.Status {
			if o.Status[i].Name == field {
				sf = &o.Status[i]
			}
		}
		if sf == nil || !sf.Watchable {
			c.Error(schema.Problem{Code: "E-TRIG-WATCH", Path: TriggerConditionPath, ID: r.ID, Field: "field", Rule: "trigger-watch",
				Message: fmt.Sprintf("%s has no watchable status field %s", path, field)})
			continue
		}
		watches = append(watches, watchRef{names[tid], obj})
	}
	for _, r := range cfg.Rows(TriggerActionPath) {
		if r.Get("disabled").Bool() {
			continue
		}
		tid := r.Get("trigger").Str()
		acts[tid]++
		typ := r.Get("type").Str()
		if typ == "kill-connections" {
			checkConnMatch(c, r)
		}
		if typ != "enable" && typ != "disable" {
			continue
		}
		obj := r.Get("object").Str()
		path, id, ok := ResolveRow(cfg, obj)
		if !ok {
			c.Error(schema.Problem{Code: "E-TRIG-OBJECT", Path: TriggerActionPath, ID: r.ID, Field: "object", Rule: "trigger-object",
				Message: fmt.Sprintf("there's no row %s", obj)})
			continue
		}
		holds = append(holds, holdRef{names[tid], path + "/" + id, typ == "enable", obj})
		if typ == "enable" && (path == "/firewall/rule" || path == "/firewall/nat") {
			row, _ := cfg.Row(path, id)
			if path == "/firewall/nat" || row.Get("action").Str() == "accept" {
				c.Warn(schema.Problem{Code: "W-TRIG-OPEN", Path: TriggerActionPath, ID: r.ID, Field: "object", Rule: "trigger-open",
					Message: fmt.Sprintf("Trigger %s can open %s when its conditions are true.", names[tid], obj)})
			}
		}
	}
	for _, t := range cfg.Rows(TriggerPath) {
		if conds[t.ID] == 0 || acts[t.ID] == 0 {
			c.Error(schema.Problem{Code: "E-TRIG-EMPTY", Path: TriggerPath, ID: t.ID, Rule: "trigger-empty",
				Message: fmt.Sprintf("trigger %s needs at least one condition and one action", t.Get("name").Str())})
		}
	}
	if msg := triggerCycle(cfg, holds, watches); msg != "" {
		c.Error(schema.Problem{Code: "E-TRIG-CYCLE", Path: TriggerPath, Rule: "trigger-cycle", Message: msg})
	}
	for i := range holds {
		for j := i + 1; j < len(holds); j++ {
			if holds[i].key == holds[j].key && holds[i].enable != holds[j].enable && holds[i].trigger != holds[j].trigger {
				c.Error(schema.Problem{Code: "E-TRIG-OPPOSED", Path: TriggerActionPath, Rule: "trigger-opposed",
					Message: fmt.Sprintf("triggers %s and %s hold %s in opposite states", holds[i].trigger, holds[j].trigger, holds[i].object)})
			}
		}
	}
}

// DefaultWatchField is the field a condition with none watches: state, or status, or running.
func DefaultWatchField(o *schema.Object) string {
	for _, n := range []string{"state", "status", "running"} {
		for _, s := range o.Status {
			if s.Name == n {
				return n
			}
		}
	}
	return "state"
}

type holdRef struct {
	trigger, key string
	enable       bool
	object       string
}

type watchRef struct{ trigger, object string }

// triggerCycle finds a trigger whose holds reach its own conditions. A watched object is the held
// row itself, or an interface the held row is (a held PPP client watched as /interface/<name>).
func triggerCycle(cfg *schema.Config, holds []holdRef, watches []watchRef) string {
	edges := map[string][]string{}
	for _, h := range holds {
		for _, w := range watches {
			wp, wid, ok := ResolveRow(cfg, w.object)
			same := ok && wp+"/"+wid == h.key
			if !same && strings.HasPrefix(w.object, "/interface/") {
				// The same interface seen through another path.
				hp, _ := SplitObject(h.object)
				_, hn := SplitObject(h.object)
				_, wn := SplitObject(w.object)
				same = strings.HasPrefix(hp, "/interface") && hn == wn
			}
			if same {
				edges[h.trigger] = append(edges[h.trigger], w.trigger)
			}
		}
	}
	var names []string
	for k := range edges {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, start := range names {
		if path := cyclePath(edges, start, start, []string{start}, map[string]bool{}); path != nil {
			return "a trigger's actions reach its own conditions: " + strings.Join(path, " -> ")
		}
	}
	return ""
}

func cyclePath(edges map[string][]string, at, goal string, path []string, seen map[string]bool) []string {
	for _, n := range edges[at] {
		if n == goal {
			return append(path, n)
		}
		if seen[n] {
			continue
		}
		seen[n] = true
		if p := cyclePath(edges, n, goal, append(path, n), seen); p != nil {
			return p
		}
	}
	return nil
}

// checkConnMatch checks a kill-connections match against /firewall/connection's kill, so a field
// it doesn't take is refused at commit, not when the trigger fires.
func checkConnMatch(c *schema.LintCheck, r schema.Row) {
	o := c.Registry.Object("/firewall/connection")
	var args []schema.Field
	if o != nil {
		for _, a := range o.Actions {
			if a.Name == "kill" {
				args = a.Args
			}
		}
	}
	for _, m := range r.Get("connection-match").Items() {
		k, v, _ := strings.Cut(m.Str(), "=")
		var f *schema.Field
		for i := range args {
			if args[i].Name == k && k != "confirm" && k != "reset" {
				f = &args[i]
			}
		}
		if f == nil {
			c.Error(schema.Problem{Code: "E-TRIG-MATCH", Path: TriggerActionPath, ID: r.ID, Field: "connection-match", Rule: "trigger-match",
				Message: fmt.Sprintf("/firewall/connection kill takes no %s", k)})
			continue
		}
		if _, err := f.Type.Normalize(v); err != nil {
			c.Error(schema.Problem{Code: "E-TRIG-MATCH", Path: TriggerActionPath, ID: r.ID, Field: "connection-match", Rule: "trigger-match",
				Message: fmt.Sprintf("%s: %v", k, err)})
		}
	}
}

// TriggerState is the config as it would be with one trigger active, or every one at once
// (Trigger ""): each object its enable and disable actions hold, held so. The lockout check looks
// at these too (15-triggers, Safety: "Self-lockout").
type TriggerState struct {
	Trigger string
	Holds   []string // "disables /firewall/rule/r1", for the warning
	Config  *schema.Config
}

// TriggerStates is the states the enabled triggers of c could put the box in: each trigger's, and,
// with more than one, all of them together. A trigger that holds nothing has none.
func TriggerStates(c *schema.Config) []TriggerState {
	type hold struct {
		path, id string
		disable  bool
		obj      string
	}
	by := map[string][]hold{}
	var order []string
	for _, r := range c.Rows(TriggerActionPath) {
		typ := r.Get("type").Str()
		if r.Get("disabled").Bool() || typ != "enable" && typ != "disable" {
			continue
		}
		t, ok := triggerOf(c, r)
		if !ok || t.Get("disabled").Bool() {
			continue
		}
		path, id, ok := ResolveRow(c, r.Get("object").Str())
		if !ok {
			continue
		}
		name := t.Get("name").Str()
		if by[name] == nil {
			order = append(order, name)
		}
		by[name] = append(by[name], hold{path, id, typ == "disable", r.Get("object").Str()})
	}
	slices.Sort(order)
	apply := func(hs []hold) (*schema.Config, []string) {
		// Disable wins over enable, as the overlay does: disables go last.
		hs = slices.Clone(hs)
		slices.SortStableFunc(hs, func(a, b hold) int {
			switch {
			case a.disable == b.disable:
				return 0
			case b.disable:
				return -1
			}
			return 1
		})
		b := c.Edit()
		var said []string
		for _, h := range hs {
			row, ok := c.Row(h.path, h.id)
			if !ok {
				continue
			}
			v, err := schema.Bool.Normalize(h.disable)
			if err != nil {
				continue
			}
			b.Put(h.path, row.With("disabled", v))
			said = append(said, map[bool]string{true: "disables ", false: "enables "}[h.disable]+h.obj)
		}
		return b.Done(), said
	}
	var all []hold
	var states []TriggerState
	for _, n := range order {
		cfg, said := apply(by[n])
		states = append(states, TriggerState{Trigger: n, Holds: said, Config: cfg})
		all = append(all, by[n]...)
	}
	if len(order) > 1 {
		cfg, said := apply(all)
		states = append(states, TriggerState{Holds: said, Config: cfg})
	}
	return states
}

package commit

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"sync"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
)

// SecretInfo is what a read returns for a secret field: that it's set, its reference,
// and a fingerprint if that's safe for this field. Never the value.
type SecretInfo struct {
	IsSet bool   `json:"is-set"`
	Ref   string `json:"ref,omitempty"`
	// SecretName is the /system/secret the field names, instead of holding a value of its own.
	SecretName  string `json:"secret-name,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

// SecretInfo describes a secret field's value for a read.
func (e *Engine) SecretInfo(f *schema.Field, v schema.Value) SecretInfo {
	info := SecretInfo{IsSet: !v.IsZero(), Ref: v.Str()}
	if n := schema.SecretNameOf(v.Str()); n != "" {
		return SecretInfo{IsSet: true, SecretName: n}
	}
	if t, ok := f.Type.(schema.SecretType); ok && t.Fingerprint != nil && info.IsSet {
		if plain, err := e.secrets.Get(info.Ref); err == nil {
			info.Fingerprint = t.Fingerprint(plain)
		}
	}
	return info
}

// EffectiveView returns config plus managed state, for ?view=effective. It reads only
// immutable data and a snapshot, so it doesn't wait on an apply.
func (e *Engine) EffectiveView(cfg *schema.Config) *schema.Effective {
	return e.effective(cfg, nil)
}

// allocatedView is the config's effective view with the numbers the running config was given
// (class ids, uids and so on), as the reconcile sees it. EffectiveView alone has none of them.
func (e *Engine) allocatedView(cfg *schema.Config) *schema.Effective {
	if al, err := e.ids.Resolve(e.idsNeeded(cfg)); err == nil {
		return e.effective(cfg, al)
	}
	return e.effective(cfg, nil)
}

// RowStatus reads a row's live status, from whichever subsystem owns the path.
func (e *Engine) RowStatus(ctx context.Context, a Actor, path, selector string) (map[string]any, error) {
	if err := a.requirePath(PermRead, path); err != nil {
		return nil, err
	}
	o, err := e.object(path)
	if err != nil {
		return nil, err
	}
	_, cfg := e.Running()
	// With the numbers the running config was given, as status such as a user's uid shows them.
	eff := e.allocatedView(cfg)
	id := selector
	if row, ok := schema.FindRow(o, cfg, selector); ok {
		id = row.ID
	} else if er, ok := eff.RowBySelector(path, selector); !ok {
		// Not config, nor a row the managed or dynamic layer holds, such as a peer an addon
		// published, read by its id (A-783).
		return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
	} else {
		id = er.ID
	}
	if st, ok := e.coreStatus(cfg, path, id); ok {
		st, faults := e.checkStatus(o, st)
		return withFaults(st, faults), nil
	}
	er, ok := eff.Row(path, id)
	if !ok {
		return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
	}
	out, err := e.graph.RowStatus(ctx, path, er)
	if err == nil {
		var faults []string
		out, faults = e.checkStatus(o, statusFor(a, path, e.addCoreStatus(path, er, out)))
		out = withFaults(out, faults)
	}
	return out, err
}

// statusFaultsKey is the key a row's answer carries, next to its status, naming the fields whose
// values did not fit their declared type. The value is removed, never sent as a wrong kind.
const statusFaultsKey = "status-faults"

func withFaults(st map[string]any, faults []string) map[string]any {
	if len(faults) == 0 {
		return st
	}
	if st == nil {
		st = map[string]any{}
	}
	st[statusFaultsKey] = faults
	return st
}

// statusFaultLogged holds the path and field pairs already logged, so a fault is one log line for the
// life of the process, however often the status is read.
var statusFaultLogged sync.Map

// checkStatus holds what a subsystem returned to what the schema declares (A-3462). A value that
// does not fit its field's type, a null, and a key the schema does not declare are removed from the
// map; their names are returned, sorted, and each is logged once per path and field. The check is
// one type switch per value.
func (e *Engine) checkStatus(o *schema.Object, st map[string]any) (map[string]any, []string) {
	if len(st) == 0 {
		return st, nil
	}
	var faults []string
	var out map[string]any
	own := func() {
		if out == nil {
			out = make(map[string]any, len(st))
			for k2, v2 := range st {
				out[k2] = v2
			}
		}
	}
	for k, v := range st {
		var err error
		f := statusFieldOf(o, k)
		if f == nil {
			// A view's rows carry the key a row is found by, id and name, whether or not the view lists it as a column.
			if o.View && (k == "id" || k == "name") {
				continue
			}
			err = errUndeclared
		} else {
			// A producer that still sends the older text form of a typed value is brought to the type; a
			// value that is not known is left out, not sent as "" (A-3548).
			nv, keep := schema.NormalizeStatusValue(f.Type, v)
			if !keep {
				own()
				delete(out, k)
				continue
			}
			if !sameValue(nv, v) {
				own()
				out[k] = nv
				v = nv
			}
			err = schema.CheckStatusValue(f.Type, v)
		}
		if err == nil {
			continue
		}
		own()
		delete(out, k)
		faults = append(faults, k)
		if _, seen := statusFaultLogged.LoadOrStore(o.Path+" "+k, true); !seen && e.log != nil {
			e.log.Error("status value does not fit its declared type", "path", o.Path, "field", k, "problem", err.Error())
		}
	}
	if out == nil {
		return st, nil
	}
	sort.Strings(faults)
	return out, faults
}

// sameValue says a normalised value is the one the producer sent, without comparing the lists and
// maps a producer may send, which are never changed in place.
func sameValue(a, b any) bool {
	switch x := a.(type) {
	case string, bool, int, int64, uint64, float64:
		return a == b
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if x[i] != y[i] {
				return false
			}
		}
		return true
	}
	return false
}

var errUndeclared = errorString("is not a field the schema declares")

type errorString string

func (e errorString) Error() string { return string(e) }

func statusFieldOf(o *schema.Object, name string) *schema.StatusField {
	for i := range o.Status {
		if o.Status[i].Name == name {
			return &o.Status[i]
		}
	}
	// A view may declare some of its columns as fields, as /ip/dns/dynamic-server does its address.
	if o.View {
		for i := range o.Fields {
			if o.Fields[i].Name == name {
				return &schema.StatusField{Name: name, Type: o.Fields[i].Type}
			}
		}
	}
	return nil
}

// statusFor takes out of a row's status what it shows of another object the actor may not read
// A BGP peer's inherited lists its template's values, and an actor refused the template's
// path keeps only the names of the settings it inherits.
func statusFor(a Actor, path string, st map[string]any) map[string]any {
	if path != "/routing/bgp/peer" || st == nil || a.CanRead("/routing/bgp/template") {
		return st
	}
	if inh, ok := st["inherited"].([]string); ok {
		names := make([]string, 0, len(inh))
		for _, v := range inh {
			n, _, _ := strings.Cut(v, "=")
			names = append(names, n+" from the template")
		}
		st["inherited"] = names
	}
	return st
}

// StatusAnswer is one row's answer in a status listing: its status, or why it has none.
type StatusAnswer struct {
	ID     string
	Status map[string]any
	// Faults names the fields whose values were left out because they did not fit the declared type.
	Faults []string
	Err    error
}

// StatusRows reads the live status of every row of a path, configured and published, in the
// effective view's order: what RowStatus answers for each, in one call. The running config and
// its effective view are taken once, and a subsystem with a listing hook reads what the rows
// share once (A-2930). A row that can't be read has its own error; the rest still answer.
func (e *Engine) StatusRows(ctx context.Context, a Actor, path string) ([]StatusAnswer, error) {
	if err := a.requirePath(PermRead, path); err != nil {
		return nil, err
	}
	o, err := e.object(path)
	if err != nil {
		return nil, err
	}
	_, cfg := e.Running()
	eff := e.allocatedView(cfg)
	var rows []schema.EffRow
	seen := map[string]bool{}
	for _, r := range eff.Rows(path) {
		// The first row with an id, as eff.Row would pick for RowStatus.
		if !seen[r.ID] {
			seen[r.ID] = true
			rows = append(rows, r)
		}
	}
	out := make([]StatusAnswer, len(rows))
	for i, r := range rows {
		out[i].ID = r.ID
	}
	if len(rows) == 0 {
		return out, nil
	}
	if _, ok := e.coreStatus(cfg, path, rows[0].ID); ok {
		for i, r := range rows {
			out[i].Status, _ = e.coreStatus(cfg, path, r.ID)
		}
		return out, nil
	}
	for i, ans := range e.graph.StatusRows(ctx, path, rows) {
		out[i].Status, out[i].Err = ans.Status, ans.Err
		if ans.Err == nil {
			out[i].Status, out[i].Faults = e.checkStatus(o, statusFor(a, path, e.addCoreStatus(path, rows[i], ans.Status)))
		}
	}
	return out, nil
}

// publishedStatus says what the core knows of a row a subsystem or addon made and the configuration never held (a
// lease's address, an addon's route): it is dynamic, and it is theirs. A subsystem reads its status from the kernel and
// the rows it was given, and says "dynamic no, owner static" of a lease's address, which the kernel holds as one of
// its own (A-5261). Only the fields the object declares are set, and an origin the subsystem could not tell from the
// kernel (static) is named from the owner.
func (e *Engine) publishedStatus(path string, er schema.EffRow, out map[string]any) map[string]any {
	o := e.reg.Object(path)
	if o == nil {
		return out
	}
	declared := func(name string) bool { return statusFieldOf(o, name) != nil }
	if out == nil {
		out = map[string]any{}
	}
	if declared("dynamic") {
		out["dynamic"] = true
	}
	if declared("owner") {
		out["owner"] = er.Owner
	}
	if declared("origin") && (out["origin"] == nil || out["origin"] == "static") {
		switch {
		case strings.HasPrefix(er.Owner, "/ip/dhcp-client") || strings.HasPrefix(er.Owner, "/ipv6/dhcp-client"):
			out["origin"] = "dhcp"
		case strings.HasPrefix(er.Owner, "addon:"):
			out["origin"] = "addon"
		default:
			out["origin"] = "managed"
		}
	}
	return out
}

// publishedKernelRows says of the kernel's table of a menu (print kernel, ?view=kernel) what publishedStatus says of a
// row's status: an entry that is a row a runtime owner published, such as a DHCP lease's address, is dynamic and its
// owner's, not "static" because the core wrote it to the kernel (A-5404). The kernel view and plain print then agree.
// Entries are matched by address and interface, which name an address or a neighbour in the kernel; a menu whose rows
// are not named so is left as its producer answered.
func (e *Engine) publishedKernelRows(path string, rows []map[string]any) {
	o := e.reg.Object(path)
	if o == nil || o.View || !o.KernelView || len(rows) == 0 || o.Field("address") == nil || o.Field("interface") == nil {
		return
	}
	_, cfg := e.Running()
	owners := map[string]schema.EffRow{}
	for _, r := range e.allocatedView(cfg).Rows(path) {
		if r.Owner != "" {
			owners[kernelEntryKey(r.Get("address").Str(), r.Get("interface").Str())] = r
		}
	}
	if len(owners) == 0 {
		return
	}
	for i, row := range rows {
		a, _ := row["address"].(string)
		in, _ := row["interface"].(string)
		er, ok := owners[kernelEntryKey(a, in)]
		if !ok {
			continue
		}
		c := make(map[string]any, len(row)+2) // a producer may hand out rows it keeps
		for k, v := range row {
			c[k] = v
		}
		rows[i] = e.publishedStatus(path, er, c)
	}
}

// kernelEntryKey names an address or a neighbour by its address, written as the kernel reads it back, and interface.
func kernelEntryKey(addr, iface string) string {
	if p, err := netip.ParsePrefix(addr); err == nil {
		addr = p.String()
	} else if a, err := netip.ParseAddr(addr); err == nil {
		addr = a.String()
	}
	return addr + " on " + iface
}

// coreStatus answers the paths whose status is the core's own, with no subsystem behind them.
func (e *Engine) coreStatus(cfg *schema.Config, path, id string) (map[string]any, bool) {
	switch path {
	case system.AuditPath:
		return e.auditStatus(), true
	case system.TokenPath:
		return e.tokenStatus(cfg, id), true
	case system.SecretPath:
		return e.secretStatus(cfg, id), true
	case system.HealthSettingsPath:
		return e.healthStatus(), true
	case system.ShellPath:
		return map[string]any{"active-sessions": e.shellRows()}, true
	}
	return nil, false
}

// addCoreStatus adds what the core itself knows of a row to what its subsystem answered.
func (e *Engine) addCoreStatus(path string, er schema.EffRow, out map[string]any) map[string]any {
	if er.Owner != "" {
		out = e.publishedStatus(path, er, out)
	}
	if path != system.UserPath {
		return out
	}
	if out == nil {
		out = map[string]any{}
	}
	for k, v := range e.totpStatus(er.Get("name").Str()) {
		out[k] = v
	}
	if at := e.passwordChanged(er.ID); at != "" {
		out["password-changed"] = at
	}
	return out
}

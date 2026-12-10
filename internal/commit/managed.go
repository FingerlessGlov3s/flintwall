package commit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	schemaha "flintwall.org/flintwall/internal/schema/ha"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/store"
)

// managedRecord is what one owner has set on one row, or one row it published. It's
// in the managed store, not the commit log: it survives commits, rollbacks and
// reboots, and never appears in history (D-03).
type managedRecord struct {
	Path      string
	ID        string
	Owner     string
	Fields    map[string]schema.Value
	Published bool
	Pos       string
	OnRelease schema.OnRelease
	// Revision counts writes to the record, for a write's if-revision (audit: "Concurrent managed
	// writes").
	Revision int64
	// Issued is, for each secret field, the reference the core made for a value the owner wrote to
	// this record itself. AddonSecret serves only these, so a reference learned anywhere else reads
	// as nothing, however it got into the record (A-793).
	Issued map[string]string
}

type managedFile struct {
	Format  int                 `json:"format,omitempty"`
	Records []managedRecordFile `json:"records"`
}

type managedRecordFile struct {
	Path      string                     `json:"path"`
	ID        string                     `json:"id"`
	Owner     string                     `json:"owner"`
	Fields    map[string]json.RawMessage `json:"fields"`
	Published bool                       `json:"published,omitempty"`
	Pos       string                     `json:"pos,omitempty"`
	OnRelease schema.OnRelease           `json:"on-release"`
	Revision  int64                      `json:"revision,omitempty"`
	Issued    map[string]string          `json:"issued,omitempty"`
}

const managedStateFile = "state.json"

// managedPendingFile journals a managed write while it applies, as journalFile does a
// commit: the records from before it, and how many times applying it has been started. A write
// whose apply kills the daemon is otherwise on disk already, and every boot applies it again.
const managedPendingFile = "pending.json"

type managedPending struct {
	Attempts int         `json:"attempts"`
	Detail   string      `json:"detail"` // who wrote what, for the alarm
	Old      managedFile `json:"old"`
}

// managedUnreadableFile keeps the records a start could not read, as they were, for an operator or
// support to look at: a later version that dropped or narrowed a field they use (A-2936).
const managedUnreadableFile = "unreadable.json"

// unreadableRecord is a managed record this version can't read: a field its object no longer has,
// or a value the field's type no longer takes.
type unreadableRecord struct {
	Record managedRecordFile `json:"record"`
	Why    string            `json:"why"`
}

func (u unreadableRecord) String() string {
	return fmt.Sprintf("%s row %s of %s: %s", u.Record.Path, u.Record.ID, u.Record.Owner, u.Why)
}

func (e *Engine) loadManaged() error {
	var f managedFile
	if _, err := e.managedDir.Load(managedStateFile, &f); err != nil {
		return err
	}
	recs, bad, err := e.decodeManaged(f)
	if err != nil {
		return err
	}
	e.setAsideManaged(bad)
	e.managed = append(e.managed, recs...)
	return nil
}

// setAsideManaged keeps records this version can't read out of the managed layer, rather than
// stopping the start: one stale value must not keep the firewall from coming up (A-2936).
// Each is kept as it was in unreadable.json, logged and audited, and the alarm is raised once the
// alarms are read.
func (e *Engine) setAsideManaged(bad []unreadableRecord) {
	if len(bad) == 0 {
		return
	}
	var kept []unreadableRecord
	if _, err := e.managedDir.Load(managedUnreadableFile, &kept); err != nil {
		e.log.Error("the managed store's unreadable records", "error", err)
	}
	for _, u := range bad {
		e.log.Error("managed record set aside", "record", u.String())
		en := System.entry("managed.unreadable")
		en.Path, en.Detail, en.Result = u.Record.Path, u.String(), "failed"
		e.mustAudit(en)
		if !slices.ContainsFunc(kept, func(k unreadableRecord) bool { return k.Record.Path == u.Record.Path && k.Record.ID == u.Record.ID }) {
			kept = append(kept, u)
		}
		e.managedUnreadable = append(e.managedUnreadable, u.String())
	}
	if err := e.managedDir.Save(managedUnreadableFile, kept); err != nil {
		e.log.Error("the managed store's unreadable records", "error", err)
	}
}

// managedUnreadableAlarm raises the alarm for records set aside at the start, once alarms are read.
func (e *Engine) managedUnreadableAlarm() {
	if n := len(e.managedUnreadable); n > 0 {
		e.raiseAlarm("managed", fmt.Sprintf("%d managed records this version can't read were set aside, and are kept in managed/%s: %s",
			n, managedUnreadableFile, strings.Join(e.managedUnreadable, "; ")))
	}
}

// followMovedRows moves a managed record on a row a schema migration moved to another table, such as an IPv6
// address to /ipv6/address (A-5220), to that table: the record names the row by path and id, and the id is
// kept. A record whose row is still where it says, or nowhere, is left as it is.
func (e *Engine) followMovedRows(running *schema.Config) {
	for i, r := range e.managed {
		if _, ok := running.Row(r.Path, r.ID); ok {
			continue
		}
		// A route record that said nothing of its family (an overlay of pref-src alone) went to IPv4's table
		// when it was read: it goes to IPv6's when its row is there.
		if r.Path == ipfam.Route4 && !r.Published {
			if _, ok := running.Row(ipfam.Route6, r.ID); ok {
				e.log.Info("managed record follows its row", "from", r.Path, "to", ipfam.Route6, "id", r.ID, "owner", r.Owner)
				e.managed[i].Path = ipfam.Route6
				continue
			}
		}
		for _, k := range schema.StagedKeys(r.Path, r.ID, 0)[1:] {
			if _, ok := running.Row(k.Path, k.ID); ok && k.ID == r.ID && e.reg.Object(k.Path) != nil {
				e.log.Info("managed record follows its row", "from", r.Path, "to", k.Path, "id", r.ID, "owner", r.Owner)
				e.managed[i].Path = k.Path
			}
		}
	}
}

func (e *Engine) decodeManaged(f managedFile) ([]managedRecord, []unreadableRecord, error) {
	recs, unknown, bad, err := decodeManagedRecords(e.reg, f)
	for _, r := range unknown {
		// An uninstalled addon's state: nothing can use it, so it isn't loaded.
		// The next save drops it, which is right for state with no owner.
		e.log.Warn("managed record for an unknown object", "path", r.Path, "owner", r.Owner)
	}
	return recs, bad, err
}

// movedRecordPath is where a managed record written before IPv4 and IPv6 had tables of their own belongs (A-5220, A-5276):
// an address or neighbour of IPv6 on /ipv6/address or /ipv6/neighbor, such as an addon's published tunnel address
// or a pool's overlay, and a route on its family's table. A record of this build's words is where it says.
func movedRecordPath(reg *schema.Registry, path string, fields map[string]json.RawMessage) string {
	switch {
	case path == "/routing/route" && reg.Object(path) == nil:
		return routeRecordPath(fields)
	case path == ipfam.Address4 || path == ipfam.Neighbor4:
		var v string
		if json.Unmarshal(fields["address"], &v) == nil && strings.Contains(v, ":") {
			if path == ipfam.Address4 {
				return ipfam.Address6
			}
			return ipfam.Neighbor6
		}
	}
	return path
}

// routeRecordPath is the table a managed record on the mixed route table of before schema version 8 belongs in
// (A-5220): its destination's family, or else the family of an address it sets, such as a WAN's pref-src. One
// that says neither goes to IPv4's table, and followMovedRows moves it to IPv6's when its row is there.
func routeRecordPath(fields map[string]json.RawMessage) string {
	names := sortedKeys(fields)
	if _, ok := fields["dst-address"]; ok {
		names = append([]string{"dst-address"}, names...)
	}
	for _, n := range names {
		var v string
		if json.Unmarshal(fields[n], &v) != nil {
			continue
		}
		if _, err := netip.ParsePrefix(v); err == nil {
			return ipfam.RoutePathFor(v)
		}
		if _, err := netip.ParseAddr(v); err == nil {
			return ipfam.RoutePathFor(v)
		}
	}
	return ipfam.Route4
}

// decodeManagedRecords reads a managed store with a registry: the records it can read, those of an
// object it doesn't know, and those it can't read. Only a store of a newer format is an error.
func decodeManagedRecords(reg *schema.Registry, f managedFile) (recs []managedRecord, unknown []managedRecordFile, bad []unreadableRecord, err error) {
	if err := store.CheckFormat("the managed store", f.Format, store.ManagedFormat); err != nil {
		return nil, nil, nil, err
	}
	for _, r := range f.Records {
		r.Path = movedRecordPath(reg, r.Path, r.Fields)
		o := reg.Object(r.Path)
		if o == nil {
			unknown = append(unknown, r)
			continue
		}
		rec := managedRecord{Path: r.Path, ID: r.ID, Owner: r.Owner, Published: r.Published, Pos: r.Pos, OnRelease: r.OnRelease,
			Revision: r.Revision, Fields: map[string]schema.Value{}, Issued: r.Issued}
		var why error
		for _, name := range sortedKeys(r.Fields) {
			fd := o.Field(name)
			if fd == nil {
				why = fmt.Errorf("%s: no such field", name)
				break
			}
			in, err := schema.DecodeStrict(r.Fields[name])
			if err != nil {
				why = fmt.Errorf("%s: %w", name, err)
				break
			}
			v, err := fd.Type.Normalize(in)
			if err != nil {
				why = fmt.Errorf("%s: %w", name, err)
				break
			}
			rec.Fields[name] = v
		}
		if why != nil {
			bad = append(bad, unreadableRecord{Record: r, Why: why.Error()})
			continue
		}
		recs = append(recs, rec)
	}
	return recs, unknown, bad, nil
}

// UnreadableManaged reads the managed store under root (an engine's Root) with reg, as a start of
// this version would, and describes each record that start would set aside. Nothing is written:
// it is for an update's migrate check, which reads the config the same way (A-2936).
func UnreadableManaged(reg *schema.Registry, root string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join(root, "managed", managedStateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var f managedFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("the managed store: %w", err)
	}
	_, _, bad, err := decodeManagedRecords(reg, f)
	if err != nil {
		return nil, err
	}
	out := make([]string, len(bad))
	for i, u := range bad {
		out[i] = u.String()
	}
	return out, nil
}

// resolveManagedPending is boot's side of the managed journal, before the boot apply. A write
// interrupted fewer than MaxFinishAttempts times is applied again with the running revision, one
// attempt more; one interrupted that often is undone first, as it may be what kills the daemon, with
// an alarm and an audit entry. It reports whether a write is pending, for the boot to clear the
// journal once its apply works. Nothing here stops the boot: a journal that can't be read is an alarm.
func (e *Engine) resolveManagedPending() bool {
	var j managedPending
	ok, err := e.managedDir.Load(managedPendingFile, &j)
	if err != nil {
		e.log.Error("the managed write journal", "error", err)
		e.raiseAlarm("managed", "the managed write journal can't be read, so a write interrupted as it applied can't be undone if it fails again: "+err.Error())
		return false
	}
	if !ok {
		return false
	}
	if j.Attempts < e.opts.MaxFinishAttempts {
		j.Attempts++
		if err := e.managedDir.Save(managedPendingFile, j); err != nil {
			e.log.Error("the managed write journal", "error", err)
			e.raiseAlarm("managed", "the managed write journal couldn't be updated: "+err.Error())
		}
		return true
	}
	old, bad, err := e.decodeManaged(j.Old)
	if err == nil {
		e.setAsideManaged(bad)
		e.managedUnreadableAlarm()
		err = e.saveManaged(old)
	}
	if err != nil {
		e.log.Error("undoing an interrupted managed write", "error", err)
		e.raiseAlarm("managed", fmt.Sprintf("a managed write (%s) was interrupted %d times as it applied, and couldn't be undone: %v", j.Detail, j.Attempts, err))
		return true
	}
	e.managedMu.Lock()
	e.managed = old
	e.managedMu.Unlock()
	if err := e.managedDir.Remove(managedPendingFile); err != nil {
		e.log.Error("the managed write journal", "error", err)
	}
	why := fmt.Sprintf("a managed write (%s) was interrupted %d times as it applied, so it was undone at boot", j.Detail, j.Attempts)
	e.log.Error(why)
	e.raiseAlarm("managed", why)
	en := System.entry("managed.abandoned")
	en.Detail, en.Result = why, "success"
	e.mustAudit(en)
	return false
}

// clearManagedPending removes the journal once a write is in effect, or undone.
func (e *Engine) clearManagedPending() {
	if err := e.managedDir.Remove(managedPendingFile); err != nil {
		e.log.Error("the managed write journal", "error", err)
		e.raiseAlarm("managed", "the managed write journal couldn't be removed, so a later boot may undo a write that worked: "+err.Error())
	}
}

// setIssued records, or with an empty ref forgets, the reference the core issued for a field.
func (r *managedRecord) setIssued(field, ref string) {
	if ref == "" {
		delete(r.Issued, field)
		return
	}
	if r.Issued == nil {
		r.Issued = map[string]string{}
	}
	r.Issued[field] = ref
}

// issue records the references a write's plain secret values were stored under: the secret.write
// entries normalizeFields made for this record. Only a value the owner wrote is issued to it; a
// field it set to a reference (refused for owners since A-793) or cleared has none.
func (r *managedRecord) issue(entries []store.AuditEntry) {
	for _, en := range entries {
		if en.Event == "secret.write" && en.Path == r.Path && r.Fields[en.Field].Str() == en.New {
			r.setIssued(en.Field, en.New)
		}
	}
}

func encodeManaged(records []managedRecord) managedFile {
	f := managedFile{Format: store.ManagedFormat, Records: []managedRecordFile{}}
	for _, r := range records {
		rf := managedRecordFile{Path: r.Path, ID: r.ID, Owner: r.Owner, Published: r.Published, Pos: r.Pos, OnRelease: r.OnRelease,
			Revision: r.Revision, Fields: map[string]json.RawMessage{}, Issued: r.Issued}
		for name, v := range r.Fields {
			rf.Fields[name] = json.RawMessage(v.String())
		}
		f.Records = append(f.Records, rf)
	}
	return f
}

func (e *Engine) saveManaged(records []managedRecord) error {
	return e.managedDir.Save(managedStateFile, encodeManaged(records))
}

func (e *Engine) managedSnapshot() []managedRecord {
	e.managedMu.Lock()
	defer e.managedMu.Unlock()
	return slices.Clone(e.managed)
}

// claimsFor returns the claims a config's rows grant. A claim traces back to a row an
// operator committed, so revoking that row revokes the claim. A disabled row grants
// nothing, which is how disabling an addon's config lets go of its fields.
func (e *Engine) claimsFor(c *schema.Config) []schema.Claim {
	var out []schema.Claim
	for _, path := range e.reg.Paths() {
		o := e.reg.Object(path)
		if o.Grants == nil && o.GrantsIn == nil {
			continue
		}
		for _, r := range c.Rows(path) {
			if r.Get("disabled").Bool() {
				continue
			}
			if o.Grants != nil {
				out = append(out, o.Grants(r)...)
			}
			if o.GrantsIn != nil {
				out = append(out, o.GrantsIn(r, c)...)
			}
		}
	}
	return addonClaims(c, out)
}

func exclusiveOwner(claims []schema.Claim, path, id, field string) string {
	for _, c := range claims {
		if !c.Overlay && !c.Publish && c.Path == path && c.ID == id && slices.Contains(c.Fields, field) {
			return c.Owner
		}
	}
	return ""
}

func overlayOwner(claims []schema.Claim, path, id, field string) string {
	for _, c := range claims {
		if c.Overlay && c.Path == path && c.ID == id && slices.Contains(c.Fields, field) {
			return c.Owner
		}
	}
	return ""
}

func claimFor(claims []schema.Claim, owner, path, id, field string) *schema.Claim {
	for i := range claims {
		c := &claims[i]
		if c.Owner == owner && !c.Publish && c.Path == path && c.ID == id && slices.Contains(c.Fields, field) {
			return c
		}
	}
	return nil
}

// publishClaim finds the claim that lets owner publish a row with these fields at path: one with
// no scope, or one whose scope field the row carries (a peer on the granted tunnel).
func publishClaim(claims []schema.Claim, owner, path string, fields map[string]schema.Value) *schema.Claim {
	for i := range claims {
		c := &claims[i]
		if c.Owner == owner && c.Publish && c.Path == path && (c.ScopeField == "" || fields[c.ScopeField].Str() == c.ScopeValue) {
			return c
		}
	}
	return nil
}

// recordActive decides whether a stored record applies under a config: it does while
// its claim stands, and after that only if its claim said to keep the value.
func recordActive(r managedRecord, claims []schema.Claim) bool {
	if r.Published {
		if publishClaim(claims, r.Owner, r.Path, r.Fields) != nil {
			return true
		}
		return r.OnRelease == schema.ReleaseKeep
	}
	for name := range r.Fields {
		if claimFor(claims, r.Owner, r.Path, r.ID, name) != nil {
			return true
		}
	}
	return r.OnRelease == schema.ReleaseKeep
}

// managedLayer is the managed state that applies under a config.
func (e *Engine) managedLayer(c *schema.Config, ids map[schema.PoolName]map[string]uint32) schema.Layer {
	kept, _ := e.withoutEnded(c, ids, e.managedSnapshot())
	return e.layerWithHolds(kept, e.claimsFor(c))
}

// withoutEnded takes out of records the port map entries an addon published on a protocol and port the
// box itself listens on under c: a WireGuard tunnel on auto that came to the port, a service moved onto
// it, an addon enabled. A destination NAT runs before the box's own input, so such an entry would send
// the service's traffic from outside to a device for as long as the device kept it up. The entries are
// ended, and the other list says what each was and why (A-3970).
func (e *Engine) withoutEnded(c *schema.Config, ids map[schema.PoolName]map[string]uint32, records []managedRecord) (kept, ended []managedRecord) {
	for _, r := range records {
		if r.Published && r.Path == firewall.PortMapEntryPath && !r.Fields["disabled"].Bool() {
			if _, ok := r.Fields["external-port"]; ok && firewall.BoxListens(c, e.reg, ids, r.Fields["protocol"].Str(), int(r.Fields["external-port"].Int())) != "" {
				ended = append(ended, r)
				continue
			}
		}
		kept = append(kept, r)
	}
	return kept, ended
}

// endedEntryNotices says, for a commit, which devices' port map entries the config's own listeners end.
func (e *Engine) endedEntryNotices(c *schema.Config, ids map[schema.PoolName]map[string]uint32) []schema.Problem {
	_, ended := e.withoutEnded(c, ids, e.managedSnapshot())
	var out []schema.Problem
	for _, r := range ended {
		proto, port := r.Fields["protocol"].Str(), int(r.Fields["external-port"].Int())
		why := firewall.BoxListens(c, e.reg, ids, proto, port)
		out = append(out, schema.Problem{Severity: schema.SevNotice, Code: "N-PORTMAP-1", Rule: "port-map-ended", Path: r.Path, ID: r.ID, Field: "external-port",
			Message: fmt.Sprintf("this commit makes the box listen on %s %d (%s), so the port map entry %s published for %s on it is ended; the device's mapping is gone and it must map another port", proto, port, why, r.Owner, r.Fields["to-address"].Str())})
	}
	return out
}

// layerWithHolds is layerOf with the HA hold of every active-only row the HA runtime has not
// written yet, while this box is not the active one (A-2170). The runtime writes its holds a poll
// after a commit, and a commit that brings an active-only row, as a replicated one does, would
// otherwise start it on the standby until then: a PPPoE session dialled and torn down, a DHCP
// request, a WireGuard handshake.
func (e *Engine) layerWithHolds(records []managedRecord, claims []schema.Claim) schema.Layer {
	l := layerOf(records, claims)
	if e.opts.ActiveOnlyHeld == nil {
		return l
	}
	asked, held := false, false
	for _, c := range claims {
		if c.Owner != schemaha.ActiveOnlyOwner || c.ID == "" || !slices.Contains(c.Fields, "disabled") {
			continue
		}
		key := schema.RowKey{Path: c.Path, ID: c.ID}
		if _, ok := l.Fields[key]["disabled"]; ok {
			continue // the runtime's own record says
		}
		if !asked {
			asked, held = true, e.opts.ActiveOnlyHeld()
		}
		if !held {
			return l
		}
		if l.Fields[key] == nil {
			l.Fields[key] = map[string]schema.LayerValue{}
		}
		l.Fields[key]["disabled"] = schema.LayerValue{Value: heldValue, Owner: schemaha.ActiveOnlyOwner}
	}
	return l
}

// heldValue is disabled=true as the schema stores it.
var heldValue, _ = schema.BoolType{}.Normalize(true)

func layerOf(records []managedRecord, claims []schema.Claim) schema.Layer {
	l := schema.Layer{Fields: map[schema.RowKey]map[string]schema.LayerValue{}, Rows: map[schema.RowKey]schema.Row{},
		RowOwners: map[schema.RowKey]string{}}
	for _, r := range records {
		if !recordActive(r, claims) {
			continue
		}
		key := schema.RowKey{Path: r.Path, ID: r.ID}
		if r.Published {
			row := schema.NewRow(r.ID, r.Pos)
			for name, v := range r.Fields {
				row = row.With(name, v)
			}
			l.Rows[key] = row
			l.RowOwners[key] = r.Owner
			continue
		}
		if l.Fields[key] == nil {
			l.Fields[key] = map[string]schema.LayerValue{}
		}
		for name, v := range r.Fields {
			l.Fields[key][name] = schema.LayerValue{Value: v, Owner: r.Owner}
		}
	}
	return l
}

// pruneManaged forgets values whose claim has ended and that weren't to be kept, so
// restoring a grant later can't bring back stale state: a rollback to last week
// won't restore last week's peer (D-03).
func (e *Engine) pruneManaged(c *schema.Config) {
	// A claim that ended in a commit awaiting its confirm comes back with a lapse: its values stay until the
	// commit is final. Confirm prunes.
	// The same while safe mode is held: its revert brings the claim back (A-4073).
	if e.confirmPending() || e.safeModeHeld() {
		return
	}
	claims := e.claimsFor(c)
	e.managedMu.Lock()
	defer e.managedMu.Unlock()
	kept := make([]managedRecord, 0, len(e.managed))
	var dropped []managedRecord
	live, ended := e.withoutEnded(c, e.ids.Owned(), e.managed)
	for _, r := range live {
		if recordActive(r, claims) || e.ownerSetAside(r.Owner) {
			kept = append(kept, r)
		} else {
			dropped = append(dropped, r)
		}
	}
	dropped = append(dropped, ended...)
	if len(dropped) == 0 {
		return
	}
	if err := e.saveManaged(kept); err != nil {
		e.log.Error("saving the managed store", "error", err)
		return
	}
	e.managed = kept
	for _, r := range dropped {
		detail := r.ID + ": claim ended, values cleared"
		if slices.ContainsFunc(ended, func(x managedRecord) bool { return x.Path == r.Path && x.ID == r.ID && x.Owner == r.Owner }) {
			detail = r.ID + ": the box now listens on the entry's port, so the entry is ended"
		}
		e.mustAudit(store.AuditEntry{Event: "managed.release", User: r.Owner, Via: "system", Path: r.Path, Result: "success",
			Detail: detail})
	}
}

// ownerSetAside says the record's owner is an installed addon the core could not read at this start (its
// objects are carried, unread, until it is repaired). Its objects and so its claims are gone for now, which
// is not the claim ending: what it set and published is kept for when a working version is installed.
func (e *Engine) ownerSetAside(owner string) bool {
	name, ok := addonName(owner)
	return ok && e.reg.Carried("/addon/"+name)
}

func (e *Engine) managedSecretRefs(keep map[string]bool) {
	for _, r := range e.managedSnapshot() {
		o := e.reg.Object(r.Path)
		if o == nil {
			continue
		}
		for name, v := range r.Fields {
			if f := o.Field(name); f != nil && f.Secret() {
				keep[v.Str()] = true
			}
		}
	}
}

// dynamicSecretRefs keeps what the dynamic layer refers to, such as the key of a certificate the
// core issued, which no commit holds (A-471). Any value there in the form of a reference counts,
// as the layer can carry a field an object doesn't declare, like the management certificate's key.
func (e *Engine) dynamicSecretRefs(keep map[string]bool) {
	if e.opts.Dynamic == nil {
		return
	}
	_, cfg := e.Running()
	l := e.opts.Dynamic(cfg, nil, false)
	for _, fields := range l.Fields {
		for _, lv := range fields {
			if schema.ValidSecretRef(lv.Value.Str()) {
				keep[lv.Value.Str()] = true
			}
		}
	}
	for _, r := range l.Rows {
		for _, n := range r.Names() {
			if v := r.Get(n).Str(); schema.ValidSecretRef(v) {
				keep[v] = true
			}
		}
	}
}

// ManagedResult is what a managed write did.
type ManagedResult struct {
	ID       string        `json:"id,omitempty"`
	Revision int64         `json:"revision,omitempty"`
	Ops      []recon.Op    `json:"ops"`
	Drift    []recon.Drift `json:"drift,omitempty"`
}

// ManagedWrite sets fields an owner has claimed on a row. Each write is one atomic
// transaction: validated by the same rules as config, reconciled, and either fully
// in effect or fully undone. It touches no candidate and no commit log. A nil value
// clears the owner's value, and the config's value applies again.
func (e *Engine) ManagedWrite(ctx context.Context, a Actor, path, selector string, fields map[string]any) (*ManagedResult, error) {
	return e.ManagedWriteIf(ctx, a, path, selector, fields, nil)
}

// ManagedWriteIf is ManagedWrite refused with a conflict when the record's revision isn't
// ifRevision, so two writers can't overwrite each other unseen. A record not yet written is
// revision 0.
func (e *Engine) ManagedWriteIf(ctx context.Context, a Actor, path, selector string, fields map[string]any, ifRevision *int64) (*ManagedResult, error) {
	o, err := e.object(path)
	if err != nil {
		return nil, err
	}
	if a.Owner == "" {
		return nil, refuse(ErrForbidden, "E-OWNER", "owner", path, "only an owner can write managed state")
	}
	if len(fields) == 0 {
		// A body that names no field would ask for no claim, and answer for any row on the box
		// whether it exists.
		return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-BODY", Rule: "fields", Path: path,
			Message: "a managed write names at least one field"}}}
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	_, running := e.Running()
	claims := e.claimsFor(running)
	if err := e.addonGate(running, a.Owner, false); err != nil {
		return nil, err
	}
	row, ok := schema.FindRow(o, running, selector)
	if a.Via == "addon" && (!ok || !claimsRow(claims, a.Owner, path, row.ID)) {
		// A row the addon has no claim on answers the same whether or not it exists, so a write
		// is not a way to ask what is on the box.
		return nil, refuse(ErrForbidden, "E-CLAIM", "claim", path, a.Owner+" has no claim on this row")
	}
	if !ok {
		return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no row "+selector)
	}
	records := e.managedSnapshot()
	idx := slices.IndexFunc(records, func(r managedRecord) bool {
		return r.Path == path && r.ID == row.ID && r.Owner == a.Owner && !r.Published
	})
	var rev int64
	if idx >= 0 {
		rev = records[idx].Revision
	}
	if ifRevision != nil && *ifRevision != rev {
		return nil, refuse(ErrConflict, "E-REVISION", "if-revision", path, fmt.Sprintf("the record is at revision %d, not %d", rev, *ifRevision))
	}
	current := func(name string) schema.Value {
		if idx >= 0 {
			return records[idx].Fields[name]
		}
		return schema.Value{}
	}
	vals, entries, problems := e.normalizeFields(a, o, row.ID, running, current, fields, nil)
	onRelease := schema.ReleaseClear
	names := sortedKeys(vals)
	for _, name := range names {
		c := claimFor(claims, a.Owner, path, row.ID, name)
		if c != nil && c.Frozen {
			problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-CLAIM", Path: path, ID: row.ID, Field: name,
				Rule: "claim", Message: a.Owner + " is disabled, and its value is only held"})
			continue
		}
		if c == nil {
			problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-CLAIM", Path: path, ID: row.ID, Field: name,
				Rule: "claim", Message: a.Owner + " has no claim on this field"})
			continue
		}
		if c.OnRelease != "" {
			onRelease = c.OnRelease
		}
	}
	if len(problems) > 0 {
		e.auditManagedDenied(a, path, problems)
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}

	rec := managedRecord{Path: path, ID: row.ID, Owner: a.Owner, OnRelease: onRelease, Revision: rev + 1, Fields: map[string]schema.Value{}}
	if idx >= 0 {
		for k, v := range records[idx].Fields {
			rec.Fields[k] = v
		}
		for k, v := range records[idx].Issued {
			rec.setIssued(k, v)
		}
	}
	for name, v := range vals {
		if v.IsZero() {
			delete(rec.Fields, name)
		} else {
			rec.Fields[name] = v
		}
		if o.Field(name).Secret() {
			rec.setIssued(name, "")
		}
	}
	rec.issue(entries)
	next := slices.Clone(records)
	switch {
	case idx >= 0 && len(rec.Fields) == 0:
		next = slices.Delete(next, idx, idx+1)
	case idx >= 0:
		next[idx] = rec
	case len(rec.Fields) > 0:
		next = append(next, rec)
	}

	// Same rules as config: check the row as it would then read.
	check := running.Edit()
	merged := row
	for name, v := range rec.Fields {
		merged = merged.With(name, v)
	}
	check.Put(path, merged)
	if errs := e.validateOverlay(check.Done(), running, a); len(errs) > 0 {
		e.auditManagedDenied(a, path, errs)
		return nil, &Error{Kind: ErrInvalid, Problems: errs}
	}

	en := a.entry("managed.write")
	en.Path, en.Result = path, "success"
	en.Detail = row.ID + ": " + strings.Join(names, ",")
	en.New = managedValuesShown(o, vals)
	res, err := e.reconcileManaged(ctx, running, records, next, append(entries, en), "")
	if res != nil {
		res.Revision = rec.Revision
	}
	return res, err
}

func (e *Engine) validateOverlay(c, previous *schema.Config, a Actor) []schema.Problem {
	all := append(schema.ValidateRowsIDs(e.reg, c, e.ids.Owned()), schema.ValidateConfigLayer(e.reg, c, previous, a.Source, e.ids.Owned(), e.lintLayer(c))...)
	// Managed state is this box's own and never replicates, so the config secondary's refusal of shared
	// changes (E-HA-50) isn't about it. Found on the lab (T-CT-9): it refused the standby's hold of every
	// active-only row, as each is a shared row, so the secondary ran them too.
	all = slices.DeleteFunc(all, func(p schema.Problem) bool { return p.Code == "E-HA-50" })
	return schema.Errors(all)
}

func (e *Engine) auditManagedDenied(a Actor, path string, problems []schema.Problem) {
	en := a.entry("managed.write")
	en.Path, en.Result = path, "denied"
	if len(problems) > 0 {
		en.Detail = problems[0].Field + " " + problems[0].Rule
	}
	e.mustAudit(en)
}

func managedValuesShown(o *schema.Object, vals map[string]schema.Value) string {
	parts := make([]string, 0, len(vals))
	for _, name := range sortedKeys(vals) {
		parts = append(parts, name+"="+showValue(o.Field(name), vals[name]))
	}
	return strings.Join(parts, " ")
}

func sortedKeys[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ManagedPublish creates a row an owner owns, such as an addon's route or a dynamic
// list entry. It appears beside configured rows, shows who owns it, and never goes
// through a commit.
func (e *Engine) ManagedPublish(ctx context.Context, a Actor, path string, fields map[string]any) (*ManagedResult, error) {
	o, err := e.object(path)
	if err != nil {
		return nil, err
	}
	if a.Owner == "" {
		return nil, refuse(ErrForbidden, "E-OWNER", "owner", path, "only an owner can write managed state")
	}
	if o.Kind == schema.Singleton {
		return nil, refuse(ErrInvalid, "E-SINGLETON", "singleton", path, "a singleton's row can't be published")
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	_, running := e.Running()
	if err := e.addonGate(running, a.Owner, true); err != nil {
		return nil, err
	}
	id := schema.NewID()
	vals, entries, problems := e.normalizeFields(a, o, id, running, func(string) schema.Value { return schema.Value{} }, fields, nil)
	if len(problems) > 0 {
		e.auditManagedDenied(a, path, problems)
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}
	c := publishClaim(e.claimsFor(running), a.Owner, path, vals)
	if c == nil {
		return nil, refuse(ErrForbidden, "E-CLAIM", "claim", path, a.Owner+" may not publish this row here")
	}
	rec := managedRecord{Path: path, ID: id, Owner: a.Owner, Published: true, OnRelease: c.OnRelease, Fields: map[string]schema.Value{}}
	if rec.OnRelease == "" {
		rec.OnRelease = schema.ReleaseClear
	}
	if o.Kind == schema.Ordered {
		// After every configured row, so operators' order isn't changed by an addon, and after every
		// row already published there, so published rows keep the order they came in (A-2934).
		last := ""
		if r, ok := running.LastRow(path); ok {
			last = r.Pos
		}
		for _, r := range e.managedSnapshot() {
			if r.Published && r.Path == path && r.Pos > last {
				last = r.Pos
			}
		}
		if rec.Pos, err = schema.PosBetween(last, ""); err != nil {
			return nil, err
		}
	}
	row := schema.NewRow(id, rec.Pos)
	for name, v := range vals {
		if !v.IsZero() && v != o.Field(name).DefaultValue() {
			rec.Fields[name] = v
			row = row.With(name, v)
		}
	}
	rec.issue(entries)
	records := e.managedSnapshot()
	next := append(slices.Clone(records), rec)
	// Checked beside every row already published, as compile will see them all: two port mappings
	// for one port are each fine alone (A-333). What's wrong with a row already there was checked
	// when it came, so only this row's problems refuse it.
	check := running.Edit()
	published := map[string]bool{}
	for k, r := range layerOf(records, e.claimsFor(running)).Rows {
		check.Put(k.Path, r)
		published[r.ID] = true
	}
	check.Put(path, row)
	errs := slices.DeleteFunc(e.validateOverlay(check.Done(), running, a), func(p schema.Problem) bool { return published[p.ID] })
	if len(errs) > 0 {
		e.auditManagedDenied(a, path, errs)
		return nil, &Error{Kind: ErrInvalid, Problems: errs}
	}
	en := a.entry("managed.publish")
	en.Path, en.Detail, en.Result = path, id, "success"
	en.New = managedValuesShown(o, vals)
	return e.reconcileManaged(ctx, running, records, next, append(entries, en), id)
}

// ManagedRemove withdraws a published row.
func (e *Engine) ManagedRemove(ctx context.Context, a Actor, path, id string) (*ManagedResult, error) {
	if _, err := e.object(path); err != nil {
		return nil, err
	}
	if a.Owner == "" {
		return nil, refuse(ErrForbidden, "E-OWNER", "owner", path, "only an owner can write managed state")
	}
	if err := e.acquire(ctx); err != nil {
		return nil, err
	}
	defer e.release()
	_, running := e.Running()
	if err := e.addonGate(running, a.Owner, false); err != nil {
		return nil, err
	}
	records := e.managedSnapshot()
	idx := slices.IndexFunc(records, func(r managedRecord) bool {
		return r.Path == path && r.ID == id && r.Owner == a.Owner && r.Published
	})
	if idx < 0 {
		return nil, refuse(ErrNotFound, "E-ROW", "row", path, "no published row "+id+" from "+a.Owner)
	}
	next := slices.Delete(slices.Clone(records), idx, idx+1)
	en := a.entry("managed.withdraw")
	en.Path, en.Detail, en.Result = path, id, "success"
	return e.reconcileManaged(ctx, running, records, next, []store.AuditEntry{en}, id)
}

// reconcileManaged saves a managed change and applies it. The plan is the normal
// one, so only what differs is touched: a write on one row can't disturb another. If
// applying fails, the old state is restored and the write is refused, so a managed
// write is never half in effect. Must hold lock.
func (e *Engine) reconcileManaged(ctx context.Context, running *schema.Config, old, next []managedRecord, entries []store.AuditEntry, id string) (*ManagedResult, error) {
	al, err := e.ids.Resolve(e.idsNeededWith(running, next))
	if err != nil {
		return nil, err
	}
	// The running config with the write's records, built as every running build is: the dynamic layer
	// (the leases' addresses and routes, the issued certificate) included, from the config as these
	// records hold it, and marked as the config being applied. Built without it, the plan took every
	// lease's address and route away (A-5426). A refusal before the apply builds the running config
	// again, so what the subsystems keep is the running config's (A-4000).
	eff := e.buildWith(running, al, true, func(c *schema.Config, ids map[schema.PoolName]map[string]uint32) schema.Layer {
		kept, _ := e.withoutEnded(c, ids, next)
		return e.layerWithHolds(kept, e.claimsFor(c))
	})
	e.graph.Prepare(ctx, eff)
	desired, err := e.graph.Compile(eff)
	if err != nil {
		e.keepRunning(ctx, false)
		return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-COMPILE", Rule: "compile", Message: err.Error()}}}
	}
	actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), e.opts.ApplyTimeout)
	defer cancel()
	actual, err := e.graph.ReadActual(actx)
	if err != nil {
		e.keepRunning(ctx, false)
		return nil, err
	}
	plan := e.graph.MakePlan(desired, actual)
	if err := e.graph.Check(actx, plan); err != nil {
		e.keepRunning(ctx, false)
		// An addon is never shown what the resolver's check printed (A-2060).
		err = recon.Redact(err)
		if prob, ok := checkProblem(err); ok {
			return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{prob}}
		}
		return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-CHECK", Rule: "check", Message: err.Error()}}}
	}
	// On record and on disk before the kernel changes: a crash from here on comes
	// back with this state, and boot reconciles to it. Numbers go first, so a number in
	// the kernel is always one the allocator knows about.
	if err := e.ids.Commit(al); err != nil {
		e.keepRunning(ctx, false)
		return nil, err
	}
	for _, en := range entries {
		en.Result = "success"
		if err := e.audit.Append(en); err != nil {
			e.keepRunning(ctx, false)
			return nil, err
		}
	}
	// The journal goes before the write, with what to go back to: an apply that kills the daemon
	// then can't become a boot loop, as boot undoes the write after MaxFinishAttempts.
	pending := managedPending{Attempts: 1, Old: encodeManaged(old)}
	if len(entries) > 0 {
		last := entries[len(entries)-1]
		pending.Detail = strings.TrimSpace(last.Event + " by " + last.User + " " + last.Path + " " + last.Detail)
	}
	if err := e.managedDir.Save(managedPendingFile, pending); err != nil {
		e.keepRunning(ctx, false)
		return nil, err
	}
	if err := e.saveManaged(next); err != nil {
		e.clearManagedPending()
		e.keepRunning(ctx, false)
		return nil, err
	}
	e.managedMu.Lock()
	e.managed = next
	e.managedMu.Unlock()

	if f, drift := e.applyAndVerify(actx, plan, desired); f != nil {
		e.mustAudit(store.AuditEntry{Event: "managed.revert", User: "system", Via: "system", Result: "failed", Detail: f.Step + ": " + f.Error})
		outcome := "the write was undone"
		if err := e.saveManaged(old); err != nil {
			// The disk still holds the write. The journal makes the next boot undo it rather than
			// apply it again.
			e.log.Error("restoring the managed store", "error", err)
			e.raiseAlarm("managed", "a failed managed write couldn't be removed from the store, and the next boot undoes it: "+err.Error())
			outcome = "the write couldn't be fully undone"
			pending.Attempts = e.opts.MaxFinishAttempts
			if err := e.managedDir.Save(managedPendingFile, pending); err != nil {
				e.log.Error("the managed write journal", "error", err)
			}
		} else {
			e.clearManagedPending()
		}
		e.managedMu.Lock()
		e.managed = old
		e.managedMu.Unlock()
		if err := e.restore(actx, running); err != nil {
			e.log.Error("restoring after a managed write failed", "error", err)
			outcome = "the write couldn't be fully undone, and the box is in its failsafe state"
		}
		return nil, &Error{Kind: ErrFailure, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-APPLY", Rule: f.Step,
			Message: fmt.Sprintf("%s: %s %s: %s", outcome, f.Step, f.Subsystem, f.Error)}}}
	} else {
		e.clearManagedPending()
		e.bus.publish(Event{Kind: "managed.write", Time: e.now().UTC()})
		return &ManagedResult{ID: id, Ops: nonNilOps(plan.Ops()), Drift: drift}, nil
	}
}

// Event is something that happened, for addons and subscribers.
type Event struct {
	Kind   string    `json:"kind"`
	Rev    int       `json:"rev,omitempty"`
	Time   time.Time `json:"time"`
	Detail string    `json:"detail,omitempty"`
	// Path, User, Session and Data are optional: what the event is about, whom it is for (an event for
	// one user, or one session, only), and its body for the event socket (A-3478).
	Path    string         `json:"path,omitempty"`
	User    string         `json:"user,omitempty"`
	Session string         `json:"session,omitempty"`
	Data    map[string]any `json:"data,omitempty"`
}

// claimsRow is whether owner holds a claim on any field of the row.
func claimsRow(claims []schema.Claim, owner, path, id string) bool {
	return slices.ContainsFunc(claims, func(c schema.Claim) bool {
		return c.Owner == owner && !c.Publish && c.Path == path && c.ID == id
	})
}

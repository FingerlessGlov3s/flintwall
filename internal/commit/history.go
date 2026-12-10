package commit

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/store"
)

// HistoryEntry is one commit in a listing.
type HistoryEntry struct {
	Rev      int              `json:"rev"`
	Parent   int              `json:"parent"`
	Time     time.Time        `json:"time"`
	Author   string           `json:"author"`
	Session  string           `json:"session,omitempty"`
	Auto     bool             `json:"auto,omitempty"`
	Via      string           `json:"via,omitempty"`
	Source   string           `json:"source"`
	Message  string           `json:"message,omitempty"`
	RevertTo *int             `json:"revert-to,omitempty"`
	Status   string           `json:"status"`
	Reason   string           `json:"reason,omitempty"`
	Hash     string           `json:"prev-hash"`
	Diff     []schema.RowDiff `json:"diff,omitempty"`
}

func (e *Engine) historyEntry(rev int, withDiff bool) (HistoryEntry, error) {
	var h HistoryEntry
	var rec *store.Record
	if cached, ok := e.headerOf(rev); ok && !withDiff {
		h = cached
	} else {
		var err error
		if rec, err = e.commits.Record(rev); err != nil {
			return HistoryEntry{}, refuse(ErrNotFound, "E-REV", "revision", "", fmt.Sprintf("no revision %d", rev))
		}
		h = HistoryEntry{Rev: rec.Rev, Parent: rec.Parent, Time: rec.Time, Author: rec.Author, Session: rec.Session, Via: rec.Via,
			Source: rec.Source, Message: rec.Message, RevertTo: rec.RevertTo, Hash: rec.PrevHash, Auto: rec.Auto}
		e.keepHeader(rev, h)
	}
	// The outcome is read each time: a commit in flight has none, and a confirm that lapses changes it.
	h.Status, h.Reason = "in-flight", ""
	if o, err := e.commits.Outcome(rev); err == nil && o != nil {
		h.Status, h.Reason = o.Status, o.Reason
	}
	if withDiff {
		if err := json.Unmarshal(rec.Diff, &rawDiffs{&h.Diff}); err != nil {
			return HistoryEntry{}, err
		}
	}
	return h, nil
}

// maxKeptHeaders is how many revisions' headers are kept in memory: a record never changes once
// written, so a list reads its snapshot and diff once and not on every call.
const maxKeptHeaders = 4096

func (e *Engine) headerOf(rev int) (HistoryEntry, bool) {
	e.hdrMu.Lock()
	defer e.hdrMu.Unlock()
	h, ok := e.hdrCache[rev]
	return h, ok
}

func (e *Engine) keepHeader(rev int, h HistoryEntry) {
	e.hdrMu.Lock()
	defer e.hdrMu.Unlock()
	if e.hdrCache == nil || len(e.hdrCache) >= maxKeptHeaders {
		e.hdrCache = map[int]HistoryEntry{}
	}
	e.hdrCache[rev] = h
}

// rawDiffs reads a stored diff. Its values are shown, not used, so they don't go back
// through a type's check: an old record stays readable after a schema change.
type rawDiffs struct{ out *[]schema.RowDiff }

func (r *rawDiffs) UnmarshalJSON(b []byte) error {
	return schema.DecodeStoredDiff(b, r.out)
}

// History lists commits, newest first.
func (e *Engine) History(limit int) ([]HistoryEntry, error) {
	revs := e.commits.Revisions()
	if limit > 0 && len(revs) > limit {
		revs = revs[:limit]
	}
	out := make([]HistoryEntry, 0, len(revs))
	for _, rev := range revs {
		h, err := e.historyEntry(rev, false)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, nil
}

// HistoryAt returns one commit with its diff.
func (e *Engine) HistoryAt(rev int) (HistoryEntry, error) { return e.historyEntry(rev, true) }

// heldWhere says where a held reason is read. It ends the text of a report's failed step, a revision's reason
// in the history and a failed commit's entry in the audit log, the one rule for all three (A-5717, MCP-24).
const heldWhere = ": a user or token that may read every path is shown it here, and it is in the revision's history and the audit log"

// heldReason is the text a failed commit's reason is replaced with, for an actor that may not read every path.
const heldReason = "withheld: the reason comes from the whole box" + heldWhere

// reasonHeld reports whether a failed commit's reason is held from the actor: the reason comes from the whole
// box, so only an actor that may read every path is shown it (A-5736, A-5717). The stored outcome and the audit
// entry keep the full text, so what an export, a forward or a verify reads is unchanged.
func (e *Engine) reasonHeld(a Actor) bool { return !e.readsAll(a) }

// holdHistory leaves a revision's reason out of a listing for an actor it is held from.
func (e *Engine) holdHistory(a Actor, hs []HistoryEntry) {
	if !e.reasonHeld(a) {
		return
	}
	for i := range hs {
		if hs[i].Reason != "" {
			hs[i].Reason = heldReason
		}
	}
}

// auditReasonEvents are the audit events that carry a failed commit's reason as their detail.
var auditReasonEvents = map[string]bool{"commit." + StatusReverted: true, "commit." + StatusRevertFailed: true,
	"commit." + store.Interrupted: true, "commit." + store.Failed: true}

// holdAudit is held for an audit entry: the detail of a failed commit's entry is its reason. The entry is a
// copy, so the log's own is not touched.
func holdAudit(en store.AuditEntry) store.AuditEntry {
	if auditReasonEvents[en.Event] && en.Detail != "" {
		en.Detail = heldReason
	}
	return en
}

// holdAudits applies holdAudit to a read's entries, for an actor the reason is held from.
func (e *Engine) holdAudits(a Actor, es []store.AuditEntry) []store.AuditEntry {
	if !e.reasonHeld(a) {
		return es
	}
	for i := range es {
		es[i] = holdAudit(es[i])
	}
	return es
}

// HistoryFor lists commits as the actor may see them: the listing holds no config, so it's the
// same for every reader.
func (e *Engine) HistoryFor(a Actor, limit int, session string) ([]HistoryEntry, error) {
	if err := a.require(PermRead, ""); err != nil {
		return nil, err
	}
	out, err := e.HistoryOf(limit, session)
	e.holdHistory(a, out)
	// A message can name a user, a token or a setting ("password of bob set by ann"): it is shown only to an
	// actor that may read the whole config, as the diff of a revision is held to the paths one may read.
	if err == nil && !a.CanRead("/") {
		for i := range out {
			out[i].Message = ""
		}
	}
	return out, err
}

// HistoryPageFor is HistoryFor from a place in the history: the commits older than revision before (0 for from
// the newest), limit of them, newest first, those of one session if one is named. It is what a reader
// follows to go past the first page; a revision that has since been removed is a place all the same.
func (e *Engine) HistoryPageFor(a Actor, before, limit int, session string) ([]HistoryEntry, error) {
	if err := a.require(PermRead, ""); err != nil {
		return nil, err
	}
	out := []HistoryEntry{}
	for _, rev := range e.commits.Revisions() {
		if before > 0 && rev >= before {
			continue
		}
		h, err := e.historyEntry(rev, false)
		if err != nil {
			return nil, err
		}
		if session != "" && h.Session != session {
			continue
		}
		out = append(out, h)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	if !a.CanRead("/") {
		for i := range out {
			out[i].Message = ""
		}
	}
	e.holdHistory(a, out)
	return out, nil
}

// HistoryAtFor is HistoryAt with the diff held to the paths the actor may read, so a past
// revision shows no more than the running config does (A-794).
func (e *Engine) HistoryAtFor(a Actor, rev int) (HistoryEntry, error) {
	if err := a.require(PermRead, ""); err != nil {
		return HistoryEntry{}, err
	}
	h, err := e.HistoryAt(rev)
	h.Diff = a.readableDiff(h.Diff)
	one := []HistoryEntry{h}
	e.holdHistory(a, one)
	h = one[0]
	// The message can name a user, a token or a setting, as the list's can.
	if !a.CanRead("/") {
		h.Message = ""
	}
	return h, err
}

// HistoryDiffFor is HistoryDiff held to the paths the actor may read (A-794).
func (e *Engine) HistoryDiffFor(a Actor, from, to int) ([]schema.RowDiff, error) {
	if err := a.require(PermRead, ""); err != nil {
		return nil, err
	}
	d, err := e.HistoryDiff(from, to)
	if err != nil {
		return nil, err
	}
	return nonNil(a.readableDiff(d)), nil
}

// readableDiff drops the rows of paths the actor can't read. An actor no path rule limits sees
// them all.
func (a Actor) readableDiff(d []schema.RowDiff) []schema.RowDiff {
	if a.Allow == nil || d == nil {
		return d
	}
	return slices.DeleteFunc(slices.Clone(d), func(r schema.RowDiff) bool { return !a.CanRead(r.Path) })
}

// readsAll reports whether the actor may read every object, as something holding the whole config,
// a backup or an export with its secrets, needs.
func (e *Engine) readsAll(a Actor) bool {
	if a.Allow == nil {
		return true
	}
	for _, p := range e.reg.Paths() {
		if !a.CanRead(p) {
			return false
		}
	}
	return true
}

// HistoryDiff compares two revisions.
func (e *Engine) HistoryDiff(from, to int) ([]schema.RowDiff, error) {
	a, err := e.configAtChecked(from)
	if err != nil {
		return nil, err
	}
	b, err := e.configAtChecked(to)
	if err != nil {
		return nil, err
	}
	return nonNil(schema.Diff(e.reg, a, b)), nil
}

func (e *Engine) configAtChecked(rev int) (*schema.Config, error) {
	c, err := e.configAt(rev)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) {
			return nil, err
		}
		return nil, refuse(ErrNotFound, "E-REV", "revision", "", fmt.Sprintf("no revision %d", rev))
	}
	return c, nil
}

// AuditEntries reads the audit log.
func (e *Engine) AuditEntries(a Actor, after int64, limit int) ([]store.AuditEntry, error) {
	if err := a.requirePath(PermRead, auditPath); err != nil {
		return nil, err
	}
	// A root login made since the last pass is in the log by the time anyone reads it (A-413).
	e.takeAudit()
	out, err := e.audit.Read(after, limit)
	out = e.holdAudits(a, out)
	if a.Allow != nil {
		// An entry about a path the actor can't read isn't shown: its values, a secret's reference
		// among them, are that path's (A-794). Entries about no path, such as logins, are.
		out = slices.DeleteFunc(out, func(en store.AuditEntry) bool { return en.Path != "" && !a.CanRead(auditObjectPath(en.Path)) })
	}
	if out == nil {
		out = []store.AuditEntry{}
	}
	return out, err
}

const auditPath = "/system/logging/audit"

// ExportDoc is the canonical form of a config: what /export format=json produces and
// what import reads. Secret fields hold references. With a passphrase, Secrets carries
// the values encrypted under it.
type ExportDoc struct {
	Format        string                     `json:"format"`
	SchemaVersion int                        `json:"schema-version"`
	Objects       map[string]json.RawMessage `json:"objects"`
	Secrets       *SecretBundle              `json:"secrets,omitempty"`
}

// SecretBundle carries secret values through an export, encrypted under a passphrase.
type SecretBundle struct {
	Salt   string            `json:"salt"`
	Values map[string]string `json:"values"`
}

const exportFormat = "flintwall-config"

// Export returns the running config in canonical form. Secrets are left out, unless
// a passphrase is given, and then only for someone with permission to take them off
// the box.
func (e *Engine) Export(a Actor, passphrase string) ([]byte, error) {
	out, _, _, err := e.exportRunning(a, passphrase)
	return out, err
}

// exportRunning is Export, with the revision and config the document was made from.
func (e *Engine) exportRunning(a Actor, passphrase string) ([]byte, int, *schema.Config, error) {
	if err := a.require(PermRead, ""); err != nil {
		return nil, 0, nil, err
	}
	if passphrase != "" {
		if err := a.require(PermSecrets, ""); err != nil {
			return nil, 0, nil, err
		}
		if !e.readsAll(a) {
			return nil, 0, nil, refuse(ErrForbidden, "E-PERM", "permission", "", "an export with its secrets is the whole config, and this user can't read all of it")
		}
		if len(passphrase) < 12 {
			return nil, 0, nil, refuse(ErrInvalid, "E-PASSPHRASE", "passphrase", "", "the passphrase must be at least 12 bytes")
		}
	}
	rev, cfg := e.Running()
	snap := cfg.Snapshot()
	doc := ExportDoc{Format: exportFormat, SchemaVersion: snap.SchemaVersion, Objects: map[string]json.RawMessage{}}
	for path, rows := range snap.Objects {
		// Only what the actor may read, as the text export and a GET do (A-794).
		if !a.CanRead(path) {
			continue
		}
		raw, err := json.Marshal(rows)
		if err != nil {
			return nil, 0, nil, err
		}
		doc.Objects[path] = raw
	}
	if passphrase != "" {
		key, err := store.NewPassKey(passphrase)
		if err != nil {
			return nil, 0, nil, err
		}
		b := &SecretBundle{Salt: key.Salt, Values: map[string]string{}}
		for _, ref := range cfg.SecretRefs(e.reg) {
			plain, err := e.secrets.Get(ref)
			if err != nil {
				return nil, 0, nil, err
			}
			sealed, err := key.Seal(ref, plain)
			if err != nil {
				return nil, 0, nil, err
			}
			b.Values[ref] = sealed
		}
		doc.Secrets = b
	}
	entry := a.entry("config.export")
	entry.Commit, entry.Result = rev, "success"
	if passphrase != "" {
		entry.Detail = "with secrets, encrypted under a passphrase"
	}
	if err := e.audit.Append(entry); err != nil {
		return nil, 0, nil, err
	}
	out, err := schema.Encode(doc)
	return out, rev, cfg, err
}

// ImportOptions tune an import.
type ImportOptions struct {
	Passphrase string
	// KeepNodeSpecific leaves this box's node-specific fields alone, for restoring
	// another box's config onto this hardware.
	KeepNodeSpecific bool
	// boxOwn marks a snapshot of this box's own config (restore-config): its secret references were
	// bound to their fields when it was written, though they may be older than retained history, so
	// the binding is not asked again; the write rule and immutability are (A-2890).
	boxOwn bool
	// FromBackup marks the config of a backup file, which this box's own export wrote: it is held to the
	// bytes a stored config is (schema.MaxStoredConfigBytes) and to no count of values, as a stored
	// config is (A-3163, A-4075). A count refused the box's own export of a long list of short values,
	// which a commit may hold; the bytes are what a file sealed by someone else is bounded by.
	FromBackup bool
}

// ImportResult is what an import staged.
type ImportResult struct {
	Candidate CandidateInfo    `json:"candidate"`
	Problems  []schema.Problem `json:"problems,omitempty"`
}

// Import loads a config into a candidate, so it gets the same diff, validation and
// preview as anything else. Nothing is applied. Anything unknown is an error (R-06).
func (e *Engine) Import(a Actor, candID string, data []byte, opts ImportOptions) (*ImportResult, error) {
	if err := a.require(PermWrite, ""); err != nil {
		return nil, err
	}
	// A file a person supplies is held to the body's value count; a backup this box wrote is read as
	// its own stored config is, by bytes only (A-3163), so an export it made always goes back in.
	decodeTop, decodeCfg := schema.DecodeStrictObject, schema.DecodeConfigBody
	if opts.FromBackup {
		decodeTop, decodeCfg = schema.DecodeStoredObject, schema.DecodeConfig
		if len(data) > schema.MaxStoredConfigBytes {
			return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-IMPORT", Rule: "bytes",
				Message: fmt.Sprintf("the backup's config is %d bytes, over the %d bytes this box reads", len(data), schema.MaxStoredConfigBytes)}}}
		}
	}
	top, err := decodeTop(data)
	if err != nil {
		return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-IMPORT", Rule: "json", Message: err.Error()}}}
	}
	var problems []schema.Problem
	for k := range top {
		switch k {
		case "format", "schema-version", "objects", "secrets":
		default:
			problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-UNKNOWN", Field: k, Rule: "unknown-field", Message: "unknown key in an import"})
		}
	}
	if f, _ := top["format"].(string); f != exportFormat {
		problems = append(problems, schema.Problem{Severity: schema.SevError, Code: "E-IMPORT", Field: "format", Rule: "format", Message: "not a Flintwall config export"})
	}
	if len(problems) > 0 {
		e.auditImportDenied(a, problems)
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}
	raw, withSecrets := top["secrets"]
	if withSecrets {
		// Putting values in needs the permission that takes them out, asked before anything is
		// decrypted, as the text import in the clear and a backup restore ask it (A-2893).
		if err := a.require(PermSecrets, ""); err != nil {
			e.auditImportDenied(a, nil)
			return nil, err
		}
	}
	bare, err := json.Marshal(map[string]any{"schema-version": top["schema-version"], "objects": top["objects"]})
	if err != nil {
		return nil, err
	}
	cfg, problems, err := decodeCfg(e.reg, bare)
	if err != nil {
		e.auditImportDenied(a, nil)
		return nil, &Error{Kind: ErrInvalid, Problems: []schema.Problem{{Severity: schema.SevError, Code: "E-IMPORT", Rule: "config", Message: err.Error()}}}
	}
	if len(problems) > 0 {
		e.auditImportDenied(a, problems)
		return nil, &Error{Kind: ErrInvalid, Problems: problems}
	}

	var sec openedSecrets
	if withSecrets {
		if sec, err = e.openSecrets(a, raw, opts.Passphrase); err != nil {
			e.auditImportDenied(a, nil)
			return nil, err
		}
	}

	var notes []schema.Problem
	if sec.kept > 0 {
		notes = append(notes, schema.Problem{Severity: schema.SevNotice, Code: "N-IMPORT-1", Field: "secrets", Rule: "secret-kept",
			Message: fmt.Sprintf("%d secret(s) in the file are already in the store under the same reference, and were left as they are", sec.kept)})
	}
	rev, latest := e.Running()
	objects, _ := top["objects"].(map[string]any)
	// The box's own ids, not the file's, for every row that stands for one of the box's (A-5748): rows are
	// matched as the text import matches them, so a re-import is an empty diff and a restore removes
	// nothing a row of the same name still wants.
	cfg = schema.MatchIDs(e.reg, cfg, latest)
	cfg = e.keepUnseen(a, cfg, latest, func(path string) bool { _, ok := objects[path]; return ok })
	if opts.KeepNodeSpecific {
		cfg = e.keepNodeSpecific(cfg, latest)
	}

	info, err := e.edit(a, candID, func(c *candidate, next *draft) ([]store.AuditEntry, error) {
		view, _, _, err := e.view(c)
		if err != nil {
			return nil, err
		}
		// A user's password the file names but this box lacks, and the store will not get from the file, is
		// this box's own for the same user (A-5732). A reference the file's secrets carry is not missing.
		target, kept := cfg, []schema.Problem(nil)
		if !opts.boxOwn {
			target, kept = e.keepLocalSecrets(cfg, view, sec.put)
		}
		if problems := e.stagedProblems(a, schema.Diff(e.reg, latest, target), latest, target,
			stageCheck{path: true, immutable: true, bind: !opts.boxOwn, supplied: sec.supplied, view: view, named: slices.Collect(maps.Keys(objects))}); len(problems) > 0 {
			return nil, stageError(problems)
		}
		// Only now, with every check passed, does anything reach the store.
		entries, err := e.storeSecrets(a, sec)
		if err != nil {
			return nil, err
		}
		notes = append(notes, kept...)
		for _, p := range e.checkSecrets(target) {
			p.Severity = schema.SevNotice
			// Say what carries it, as the text import does (A-5731): this file had no value for it.
			if o := e.reg.Object(p.Path); o != nil && o.Field(p.Field) != nil {
				who := "this row"
				if r, ok := target.Row(p.Path, p.ID); ok && o.Key != "" && r.Get(o.Key).Str() != "" {
					who = r.Get(o.Key).Str()
				}
				p.Message = fmt.Sprintf("%s has no value for this secret on this box, and this file doesn't carry it. %s. /commit is refused until then", who, upperFirst(missingSecretHint(o.Field(p.Field))))
			}
			notes = append(notes, p)
		}
		next.ReplaceAll(changesBetween(e.reg, latest, target))
		c.base = rev
		en := a.entry("config.import")
		en.Detail = fmt.Sprintf("into candidate %s, %d changes", c.id, next.Len())
		return append(entries, en), nil
	})
	if err != nil {
		return nil, err
	}
	return &ImportResult{Candidate: info, Problems: notes}, nil
}

func (e *Engine) auditImportDenied(a Actor, problems []schema.Problem) {
	en := a.entry("config.import")
	en.Result = "denied"
	if len(problems) > 0 {
		en.Detail = strings.TrimSpace(problems[0].Path + " " + problems[0].Field + " " + problems[0].Rule)
	}
	e.mustAudit(en)
}

// openedSecrets is a secrets block read and checked, before anything is stored.
type openedSecrets struct {
	// put are the values to store, under references the store does not hold.
	put map[string][]byte
	// supplied are the references whose values came from the file: put's, and for an actor who reads
	// everything, those the store holds with the same value.
	supplied map[string]bool
	// kept counts references already in the store, left as they are.
	kept int
}

// openSecrets decrypts a secrets block and decides what each entry is, storing nothing (A-2893). For a
// reference the store already holds, the answer is the same whatever the value, unless the actor may
// read every path and holds backup-secrets, and so could export that value anyway: then a different
// value is refused, as a restore must not leave a reference meaning something else, and the same value
// is supplied.
func (e *Engine) openSecrets(a Actor, raw any, passphrase string) (openedSecrets, error) {
	out := openedSecrets{put: map[string][]byte{}, supplied: map[string]bool{}}
	m, ok := raw.(map[string]any)
	if !ok {
		return out, refuse(ErrInvalid, "E-IMPORT", "secrets", "", "secrets must be an object")
	}
	salt, _ := m["salt"].(string)
	values, _ := m["values"].(map[string]any)
	if passphrase == "" {
		return out, refuse(ErrInvalid, "E-PASSPHRASE", "passphrase", "", "this file holds encrypted secrets: give its passphrase")
	}
	key, err := store.OpenPassKey(passphrase, salt)
	if err != nil {
		return out, refuse(ErrInvalid, "E-IMPORT", "secrets", "", err.Error())
	}
	compare := a.Can(PermSecrets) && e.readsAll(a)
	for _, ref := range sortedKeys(values) {
		s, _ := values[ref].(string)
		p, err := key.Open(ref, s)
		if err != nil {
			return out, refuse(ErrInvalid, "E-PASSPHRASE", "passphrase", "", err.Error())
		}
		if !schema.ValidSecretRef(ref) {
			return out, refuse(ErrInvalid, "E-IMPORT", "secrets", "", "an entry of secrets is not a secret reference")
		}
		switch {
		case !e.secrets.Has(ref):
			out.put[ref] = p
			out.supplied[ref] = true
		case !compare:
			out.kept++
		case e.secrets.Matches(ref, p):
			out.supplied[ref] = true
		default:
			return out, refuse(ErrConflict, "E-IMPORT", "secrets", "", ref+" already holds a different value on this box")
		}
	}
	return out, nil
}

// storeSecrets stores what openSecrets found new, and returns an audit entry for each.
func (e *Engine) storeSecrets(a Actor, sec openedSecrets) ([]store.AuditEntry, error) {
	var entries []store.AuditEntry
	for _, ref := range sortedKeys(sec.put) {
		if err := e.secrets.PutAt(ref, sec.put[ref]); err != nil {
			return nil, err
		}
		en := a.entry("secret.write")
		en.New, en.Detail = ref, "restored from an export"
		entries = append(entries, en)
	}
	return entries, nil
}

// keepNodeSpecific replaces a file's node-specific fields with this box's own, on rows
// both have. A row only the file has keeps what the file says, as there's nothing local
// to keep, and a row only this box has is still removed: the file decides what exists.
func (e *Engine) keepNodeSpecific(cfg, local *schema.Config) *schema.Config {
	b := cfg.Edit()
	for _, path := range e.reg.Paths() {
		o := e.reg.Object(path)
		rows := cfg.Rows(path)
		if o.Kind == schema.Singleton && len(rows) == 0 {
			rows = []schema.Row{schema.NewRow(schema.SingletonID, "")}
		}
		for _, r := range rows {
			lr, ok := local.Row(path, r.ID)
			if !ok && o.Kind != schema.Singleton {
				continue
			}
			for i := range o.Fields {
				if f := &o.Fields[i]; f.NodeSpecific {
					r = r.With(f.Name, lr.Get(f.Name))
				}
			}
			b.Put(path, r)
		}
	}
	return b.Done()
}

// changesBetween expresses "make a look like b" as candidate changes.
func changesBetween(reg *schema.Registry, a, b *schema.Config) Changes {
	out := Changes{}
	for _, d := range schema.Diff(reg, a, b) {
		key := schema.RowKey{Path: d.Path, ID: d.ID}
		switch d.Op {
		case "remove":
			out[key] = &RowChange{Op: OpRemove}
		case "add":
			r, _ := b.Row(d.Path, d.ID)
			set := map[string]schema.Value{}
			for _, n := range r.Names() {
				set[n] = r.Get(n)
			}
			out[key] = &RowChange{Op: OpAdd, Set: set, Pos: r.Pos}
		case "update":
			ch := &RowChange{Op: OpUpdate, Set: map[string]schema.Value{}}
			for _, f := range d.Fields {
				ch.Set[f.Name] = f.New
			}
			if d.Moved {
				r, _ := b.Row(d.Path, d.ID)
				ch.Pos = r.Pos
			}
			out[key] = ch
		}
	}
	return out
}

// dependencyOrder sorts object types so a row comes after anything it refers to.
func (e *Engine) dependencyOrder() []string {
	var out []string
	seen := map[string]bool{}
	var visit func(string)
	visit = func(path string) {
		if seen[path] {
			return
		}
		seen[path] = true
		o := e.reg.Object(path)
		for i := range o.Fields {
			t := o.Fields[i].Type
			if l, ok := t.(schema.ListType); ok {
				t = l.Elem
			}
			if or, ok := t.(schema.OrType); ok {
				t = or.Elem
			}
			if r, ok := t.(schema.RefType); ok {
				visit(r.Path)
			}
		}
		out = append(out, path)
	}
	for _, p := range e.reg.Paths() {
		visit(p)
	}
	return out
}

// maxCommitsSince bounds a preview: a version months behind has more commits than anyone reads, and
// the list says so when it stops.
const maxCommitsSince = 500

// commitsSince lists the applied commits after rev, oldest first, for what activating an older version
// would not have (A-1522). The diffs are the actor's to read.
func (e *Engine) commitsSince(a Actor, rev int) ([]recon.CommitInfo, error) {
	if err := a.require(PermRead, ""); err != nil {
		return nil, err
	}
	hist, err := e.History(0)
	if err != nil {
		return nil, err
	}
	var out []recon.CommitInfo
	for _, h := range hist { // newest first
		if h.Rev <= rev {
			break
		}
		if h.Status != StatusApplied {
			continue
		}
		if len(out) >= maxCommitsSince {
			return append([]recon.CommitInfo{}, reverseInfos(out)...), fmt.Errorf("%w: more than %d commits since revision %d", recon.ErrViewTooBig, maxCommitsSince, rev)
		}
		full, err := e.HistoryAtFor(a, h.Rev)
		if err != nil {
			return nil, err
		}
		out = append(out, recon.CommitInfo{Rev: h.Rev, Time: h.Time, Author: h.Author, Message: h.Message, Diff: full.Diff})
	}
	return reverseInfos(out), nil
}

func reverseInfos(in []recon.CommitInfo) []recon.CommitInfo {
	out := make([]recon.CommitInfo, len(in))
	for i, c := range in {
		out[len(in)-1-i] = c
	}
	return out
}

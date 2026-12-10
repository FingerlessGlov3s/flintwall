package commit

import (
	"flintwall.org/flintwall/internal/recon"
	"fmt"
	"strconv"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/store"
)

// The audit log's settings, status, actions and pruning (A-1493, A-1494, A-1545).

// auditSetting reads a /system/logging/audit field of the running config, with its default.
func (e *Engine) auditSetting(name string) schema.Value {
	_, cfg := e.Running()
	r, _ := cfg.Row(system.AuditPath, schema.SingletonID)
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	return system.Default(&system.Audit, name)
}

// pruneAudit removes old segments by the running config's retention and max-size, on the record. A
// prune the size limit forced raises audit-pruned-early; a later one that needs no force clears it.
func (e *Engine) pruneAudit() {
	ret, _ := schema.ParseDuration(e.auditSetting("retention").Str())
	if ret > 0 && !e.clockTrusted() {
		// Age is judged by a clock nobody has confirmed: only the size limit applies.
		e.log.Warn("audit retention by age is not applied while the clock is not synchronised")
		ret = 0
	}
	e.pruneAuditWith(ret, e.auditSetting("max-size").Int())
}

func (e *Engine) pruneAuditWith(ret time.Duration, max int64) {
	res, err := e.audit.Prune(ret, max)
	if err != nil {
		e.log.Error("audit pruning", "error", err)
		return
	}
	if res.AgeRefused {
		e.log.Error("audit retention by age is held: the clock may be wrong, so nothing is removed by age", "retention", ret.String())
	}
	if res.Early {
		e.raiseAlarm("audit-pruned-early", fmt.Sprintf("the audit log was larger than its max-size, so entries %d to %d were removed before their retention was up. Raise max-size, send the log off the box with forward-action, or make room", res.FromSeq, res.ToSeq))
		return
	}
	if res.Segments == 0 {
		if st, err := e.audit.Status(); err == nil && st.Size <= max {
			e.clearAlarm("audit-pruned-early")
		}
	}
}

// parseAuditTime reads a time argument: RFC 3339, or a date.
func parseAuditTime(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	for _, layout := range []string{time.RFC3339, "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%q isn't a time: use RFC 3339 or a date such as 2026-11-01", s)
}

// AuditFilterFromArgs builds a filter from an action's or a query's arguments.
func AuditFilterFromArgs(args map[string]any) (store.AuditFilter, error) {
	str := func(k string) string { s, _ := args[k].(string); return s }
	num := func(k string) int64 {
		switch v := args[k].(type) {
		case float64:
			return int64(v)
		case int:
			return int64(v)
		case int64:
			return v
		case interface{ Int64() (int64, error) }:
			n, _ := v.Int64()
			return n
		}
		return 0
	}
	f := store.AuditFilter{User: str("user"), Event: str("event"), Path: str("path"), Result: str("result"), Via: str("via"), After: num("after"), Limit: int(num("limit"))}
	var err error
	if f.From, err = parseAuditTime(str("from")); err != nil {
		return f, refuse(ErrInvalid, "E-TYPE", "type", system.AuditPath, "from: "+err.Error())
	}
	if f.To, err = parseAuditTime(str("to")); err != nil {
		return f, refuse(ErrInvalid, "E-TYPE", "type", system.AuditPath, "to: "+err.Error())
	}
	return f, nil
}

// auditObjectPath is the object an audit entry's path is about. The entries of a password, a code or a token
// action carry the user's or the token's name after a space ("/system/user bob"), which is not a path the
// rules are written for: the rule is asked about the part before it.
func auditObjectPath(p string) string {
	if i := strings.IndexByte(p, ' '); i > 0 {
		return p[:i]
	}
	return p
}

// auditReadable adds to a filter what the actor may read, so the filter's limit counts the entries the actor is
// shown and a page is never short because of the ones left out.
func (e *Engine) auditReadable(a Actor, f store.AuditFilter) store.AuditFilter {
	if a.Allow == nil {
		return f
	}
	keep := f.Keep
	f.Keep = func(en store.AuditEntry) bool {
		return (keep == nil || keep(en)) && (en.Path == "" || a.CanRead(auditObjectPath(en.Path)))
	}
	return f
}

// AuditEntriesFiltered reads the audit log with a filter. An entry about a path the actor can't read is
// not shown (A-794).
func (e *Engine) AuditEntriesFiltered(a Actor, f store.AuditFilter) ([]store.AuditEntry, error) {
	if err := a.requirePath(PermRead, auditPath); err != nil {
		return nil, err
	}
	e.takeAudit()
	out, err := e.audit.ReadFiltered(e.auditReadable(a, f))
	out = e.holdAudits(a, out)
	if out == nil {
		out = []store.AuditEntry{}
	}
	return out, err
}

// auditAction is /system/logging/audit's actions, all reads.
func (e *Engine) auditAction(a Actor, name string, args map[string]any) (map[string]any, error) {
	if err := a.requirePath(PermRead, auditPath); err != nil {
		return nil, err
	}
	switch name {
	case "verify":
		res, err := e.VerifyIntegrity(a)
		if err != nil {
			return nil, err
		}
		out := map[string]any{"ok": res.Audit == nil, "chain": chainText(res.Audit)}
		if res.Audit != nil {
			out["break"] = res.Audit
		}
		if res.TailMissing != "" {
			out["commit-log-tail"] = res.TailMissing
		}
		if res.CommitLog != nil {
			out["commit-log"] = fmt.Sprintf("revision %d: %s", res.CommitLog.Rev, res.CommitLog.Reason)
		}
		return out, nil
	case "print", "export":
		f, err := AuditFilterFromArgs(args)
		if err != nil {
			if name == "export" {
				e.auditExport(a, "", 0, err)
			}
			return nil, err
		}
		if name == "print" && f.Limit == 0 {
			f.Limit = 200
		}
		if name == "export" {
			// Export moves the record itself off the box, so it is on the record, with its filter.
			return e.auditExportLines(a, f)
		}
		ents, err := e.AuditEntriesFiltered(a, f)
		if err != nil {
			return nil, err
		}
		return map[string]any{"entries": ents}, nil
	}
	return nil, refuse(ErrNotFound, "E-ACTION", "unknown-action", auditPath, "this object has no such action")
}

func chainText(b *store.AuditBreak) string {
	if b == nil {
		return "ok"
	}
	return fmt.Sprintf("broken at entry %d (line %d): %s", b.Seq, b.Line, b.Reason)
}

// auditStatus is /system/logging/audit's status.
func (e *Engine) auditStatus() map[string]any {
	out := map[string]any{"entries": 0, "first-seq": 0, "last-seq": 0, "size": 0, "oldest": "", "chain": "not checked yet",
		"last-verified": "", "forwarded-seq": 0, "forward-state": "off"}
	if st, err := e.audit.Status(); err == nil {
		out["entries"], out["first-seq"], out["last-seq"], out["size"] = st.Entries, st.FirstSeq, st.LastSeq, st.Size
		if !st.Oldest.IsZero() {
			out["oldest"] = st.Oldest.UTC().Format(time.RFC3339)
		}
	}
	e.verifyMu.Lock()
	if !e.verifiedAt.IsZero() {
		out["chain"] = chainText(e.verified.Audit)
		out["last-verified"] = e.verifiedAt.UTC().Format(time.RFC3339)
	}
	e.verifyMu.Unlock()
	for k, v := range e.forwardStatus() {
		out[k] = v
	}
	return out
}

// auditExport records that the audit log was exported: who, with what filter and how many entries went,
// or that it failed. It is written after the read, so the export does not contain its own entry.
func (e *Engine) auditExport(a Actor, filter string, n int, err error) {
	en := a.entry("audit.export")
	en.Path, en.Result = auditPath, "success"
	en.Detail = fmt.Sprintf("%d entries", n)
	if filter != "" {
		en.Detail += ", " + filter
	}
	if err != nil {
		en.Result = "failed"
		en.Detail = err.Error()
	}
	e.mustAudit(en)
}

// auditFilterText says a filter in words, leaving out what it does not set.
func auditFilterText(f store.AuditFilter) string {
	var parts []string
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, k+"="+v)
		}
	}
	add("user", f.User)
	add("event", f.Event)
	add("path", f.Path)
	add("result", f.Result)
	add("via", f.Via)
	if !f.From.IsZero() {
		add("from", f.From.UTC().Format(time.RFC3339))
	}
	if !f.To.IsZero() {
		add("to", f.To.UTC().Format(time.RFC3339))
	}
	if f.After != 0 {
		add("after", strconv.FormatInt(f.After, 10))
	}
	if f.Limit != 0 {
		add("limit", strconv.Itoa(f.Limit))
	}
	if len(parts) == 0 {
		return "no filter"
	}
	return strings.Join(parts, " ")
}

// auditExportMaxBytes is the most lines one export holds in its reply. The entries are written out one at a
// time as the log is read, so the box never holds the log twice; an export that reaches the size
// says where to go on from, with after.
var auditExportMaxBytes = 32 << 20

// auditExportLines is the audit action export: the entries the filter lets through, one line each, written
// as they are read. It is on the record, with its filter and how many entries went.
func (e *Engine) auditExportLines(a Actor, f store.AuditFilter) (map[string]any, error) {
	e.takeAudit()
	var b strings.Builder
	var n int
	var last int64
	more := false
	held := e.reasonHeld(a)
	err := e.audit.ReadEach(e.auditReadable(a, f), func(en store.AuditEntry) bool {
		if b.Len() >= auditExportMaxBytes {
			more = true
			return true
		}
		if held {
			en = holdAudit(en)
		}
		line, _ := schema.Encode(en)
		b.WriteString(strings.Join(strings.Fields(string(line)), " "))
		b.WriteByte('\n')
		n++
		last = en.Seq
		return false
	})
	text := auditFilterText(f)
	if more {
		text += ", cut at the size limit"
	}
	e.auditExport(a, text, n, err)
	if err != nil {
		return nil, err
	}
	info := map[string]any{"entries": n}
	if more {
		info["next-after"] = last
		info["note"] = "The export reached its size limit. Run it again with after set to next-after for the rest."
	}
	return map[string]any{"file": recon.BytesFile("audit-"+e.now().UTC().Format("20060102T150405Z")+".jsonl", "application/x-ndjson", []byte(b.String()), info)}, nil
}

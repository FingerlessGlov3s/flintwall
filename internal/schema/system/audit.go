package system

import (
	"time"

	"flintwall.org/flintwall/internal/schema"
)

// AuditPath is /system/logging/audit.
const AuditPath = "/system/logging/audit"

// Audit is the audit log's settings and status (A-1493, A-1494). The log has its own store and no
// logging rule can turn it off.
var Audit = schema.Object{
	Path: AuditPath, Title: "Audit log", Kind: schema.Singleton,
	Help: "Who changed what. The log has its own store and no logging rule can turn it off. Each record carries the hash of the one before, so a removed or changed record is detectable; that shows tampering and does not prevent it, so a copy sent off the box by forward-action is the protection against root on the box rewriting the whole file. Old records are removed a segment at a time, on the record.",
	Fields: []schema.Field{
		{Name: "retention", Type: schema.Duration(24*time.Hour, 3650*24*time.Hour), Default: "365d", Impact: live, Group: "Keeping",
			Help: "Segments whose newest record is older than this are removed. The removal is itself recorded."},
		{Name: "max-size", Type: schema.Size(1<<20, 1<<40), Default: "100M", Impact: live, Group: "Keeping",
			Help: "When the log is larger than this, the oldest segments are removed even if retention would keep them, on the record, and the audit-pruned-early alarm is raised. The record being written is never removed."},
		{Name: "forward-action", Type: schema.Or(actionName, "none"), Default: "none", Impact: live, Group: "Forwarding",
			Help: "The name of a remote logging action that each record is sent to as it is written, as one message holding the record as JSON with its seq and hash, so a collector can check the chain. none sends nothing. After an outage the box resends from the last record the collector was sent."},
	},
	Status: []schema.StatusField{
		{Name: "entries", Type: schema.Gauge("count"), Help: "Records kept."},
		{Name: "first-seq", Type: schema.Gauge("count"), Help: "The number of the oldest record kept."},
		{Name: "last-seq", Type: schema.Gauge("count"), Help: "The number of the newest record."},
		{Name: "size", Type: schema.Gauge("bytes"), Help: "Bytes on disk."},
		{Name: "oldest", Type: schema.String(64), Help: "When the oldest record kept was written."},
		{Name: "chain", Type: schema.String(256), Help: "ok, or where the chain first breaks. Checked every few hours and on a verify."},
		{Name: "last-verified", Type: schema.Time, Help: "When the chain was last checked."},
		{Name: "forwarded-seq", Type: schema.Gauge("count"), Help: "The number of the newest record sent to the forward-action."},
		{Name: "forward-state", Type: schema.Enum("off", "current", "behind", "unreachable"), Help: "Whether forwarding is keeping up."},
	},
	Actions: []schema.Action{
		{Name: "verify", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Checks the hash chain from the start of the kept log and says where it first breaks."},
		{Name: "print", Shows: schema.ShowsTable, ShowsKey: "entries", Needs: "read", ReadOnly: true, Scope: schema.ScopeObject, Help: "Lists records, newest last. Narrow it with the arguments; they combine.", Args: []schema.Field{
			{Name: "user", Type: schema.String(64), Help: "Only this user's."},
			{Name: "event", Type: schema.String(64), Help: "Only this event, or a family of them: commit matches commit.applied."},
			{Name: "path", Type: schema.String(256), Help: "Only records about this path or under it."},
			{Name: "result", Type: schema.Enum("success", "denied", "failed", "started"), Help: "Only this result."},
			{Name: "via", Type: schema.Enum("console", "ssh", "web", "api", "cli", "addon", "system"), Help: "Only this channel."},
			{Name: "from", Type: schema.String(40), Help: "Only records from this time on (RFC 3339 or a date)."},
			{Name: "to", Type: schema.String(40), Help: "Only records before this time."},
			{Name: "after", Type: schema.Int(0, 1<<62), Help: "Only records numbered above this."},
			{Name: "limit", Type: schema.Int(1, 10000), Default: 200, Help: "At most this many."},
		}},
		{Name: "export", Result: schema.ResultFile, Needs: "read", ReadOnly: true, Audited: true, Scope: schema.ScopeObject, Help: "Returns the records in a time range as JSON lines, for an auditor. Needs read on this path.", Args: []schema.Field{
			{Name: "user", Type: schema.String(64), Help: "Only this user's."},
			{Name: "event", Type: schema.String(64), Help: "Only this event, or a family of them: commit matches commit.applied."},
			{Name: "path", Type: schema.String(256), Help: "Only records about this path or under it."},
			{Name: "result", Type: schema.Enum("success", "denied", "failed", "started"), Help: "Only this result."},
			{Name: "via", Type: schema.Enum("console", "ssh", "web", "api", "cli", "addon", "system"), Help: "Only this channel."},
			{Name: "from", Type: schema.String(40), Help: "From this time (RFC 3339 or a date)."},
			{Name: "to", Type: schema.String(40), Help: "Before this time."},
			{Name: "after", Type: schema.Int(0, 1<<62), Help: "Only records numbered above this, which is where a cut export continues."},
			{Name: "limit", Type: schema.Int(1, 10000), Help: "At most this many records. Unset is every record in range, up to the size one export holds."},
		}},
	},
	Validate: func(c *schema.RowCheck) {
		name := c.Get("forward-action").Str()
		if name == "" || name == "none" {
			// An unset forward-action is none too, and a row exists once anything is set on it.
			c.Notice("W-AUDIT-1", "forward-action", "no-copy", "nothing is sent off the box, so a chain kept only here can't survive someone with root on it")
			return
		}
		for _, a := range c.Config.Rows(LoggingActionPath) {
			if a.Get("name").Str() != name {
				continue
			}
			if a.Get("target").Str() != "remote" {
				c.Error("E-AUDIT-1", "forward-action", "not-remote", "must be a remote action: a copy kept on this box protects nothing")
				return
			}
			if p := a.Get("remote-protocol"); p.IsZero() || p.Str() == "udp" {
				c.Warn("W-AUDIT-2", "forward-action", "udp", "this action sends over UDP, which has no delivery: a record can be lost in transit without either side knowing. Use tcp or tls")
			}
			return
		}
		c.Error("E-AUDIT-1", "forward-action", "not-remote", "must name a remote logging action of this box")
	},
}

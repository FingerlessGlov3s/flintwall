package system

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/schema"
)

// certificateStub stands in for /system/certificate where only logging's own declarations are read
// for their defaults: the real object refers to the firewall's, and a reference needs its target.
var certificateStub = &schema.Object{Path: CertPath, Title: "Certificates", Help: "The certificates.", Kind: schema.Collection, Key: "name", Fields: []schema.Field{{Name: "name", Type: schema.Text(64), Required: true, Help: "The name."}}}

var loggingDeclared = sync.OnceValue(func() *schema.Registry {
	reg, err := schema.NewRegistry(append(slices.Clone(LoggingObjects), certificateStub))
	if err != nil {
		panic(err)
	}
	return reg
})

// lget reads a logging field with its default applied.
func lget(path string, r schema.Row, name string) schema.Value {
	if v := r.Get(name); !v.IsZero() {
		return v
	}
	if f := loggingDeclared().Object(path).Field(name); f != nil {
		return f.DefaultValue()
	}
	return schema.Value{}
}

func facilityNumber(name string) int {
	n, _ := logd.ParseFacility(name)
	return n
}

// actionOf is an action row as logd takes it.
func actionOf(cfg *schema.Config, r schema.Row) logd.Action {
	g := func(n string) schema.Value { return lget(LoggingActionPath, r, n) }
	a := logd.Action{Name: g("name").Str(), Target: g("target").Str(), Facility: facilityNumber(g("syslog-facility").Str()),
		RateLimit: int(g("rate-limit").Int()), RateLimitBurst: int(g("rate-limit-burst").Int()), Disabled: g("disabled").Bool()}
	// The CA is resolved here, from the certificate row: a disabled or untrusted row gives none, and
	// the validation refuses the action then.
	if id := g("ca-certificate").Str(); id != "" {
		if cr, ok := cfg.Row("/system/certificate", id); ok {
			a.CAPEM = TrustedPEM(cr)
		}
	}
	switch a.Target {
	case "memory":
		a.MemoryLines = int(g("memory-lines").Int())
	case "disk":
		a.DiskFileName, a.DiskMaxSize, a.DiskFileCount = g("disk-file-name").Str(), g("disk-max-size").Int(), int(g("disk-file-count").Int())
	case "remote":
		a.Remote, a.RemotePort, a.Protocol, a.Format = g("remote").Str(), int(g("remote-port").Int()), g("remote-protocol").Str(), g("remote-log-format").Str()
		a.SrcAddress, a.CheckCertificate, a.TLSServerName = g("src-address").Str(), g("check-certificate").Bool(), g("tls-server-name").Str()
		a.UDPMaxSize, a.QueueSize, a.QueueToDisk, a.QueueDiskMax = int(g("udp-max-size").Int()), int(g("queue-size").Int()), g("queue-to-disk").Bool(), g("queue-disk-max").Int()
	}
	return a
}

// EffectiveActions are the actions in force: the rows, and with default-rules the built-in ones the
// rows don't replace.
func EffectiveActions(cfg *schema.Config) []logd.Action {
	var out []logd.Action
	names := map[string]bool{}
	for _, r := range cfg.Rows(LoggingActionPath) {
		a := actionOf(cfg, r)
		names[a.Name] = true
		out = append(out, a)
	}
	if !defaultRulesOff(cfg) {
		for _, a := range logd.DefaultActions() {
			if !names[a.Name] {
				out = append(out, a)
			}
		}
	}
	return out
}

// EffectiveRules are the rules in force: the rows, then with default-rules the built-in ones.
func EffectiveRules(cfg *schema.Config) []logd.Rule {
	var out []logd.Rule
	for _, r := range cfg.Rows(LoggingRulePath) {
		g := func(n string) schema.Value { return lget(LoggingRulePath, r, n) }
		sev, _ := logd.ParseSeverity(g("severity").Str())
		fac := -1
		if f := g("syslog-facility").Str(); f != "action" {
			fac = facilityNumber(f)
		}
		var topics []string
		for _, t := range g("topics").Items() {
			topics = append(topics, t.Str())
		}
		out = append(out, logd.Rule{ID: r.ID, Topics: topics, Severity: sev, Action: g("action").Str(), Facility: fac, Disabled: g("disabled").Bool()})
	}
	if !defaultRulesOff(cfg) {
		out = append(out, logd.DefaultRules()...)
	}
	return out
}

func effectiveAction(cfg *schema.Config, name string) (logd.Action, bool) {
	for _, a := range EffectiveActions(cfg) {
		if a.Name == name {
			return a, true
		}
	}
	return logd.Action{}, false
}

// LogdConfig is what logging's rows make of logd's config. The caller adds what other areas decide:
// the firewall's group and rule names, the box's name and the revision.
func LogdConfig(cfg *schema.Config) logd.Config {
	s := singletonRow(cfg, LoggingSettingsPath)
	g := func(n string) schema.Value { return lget(LoggingSettingsPath, s, n) }
	ret, _ := schema.ParseDuration(g("retention").Str())
	c := logd.Config{Hostname: g("hostname").Str(), Precision: g("timestamp-precision").Str(), Kernel: g("kernel-messages").Bool(),
		SrcAddress: g("src-address").Str(), Retention: logd.Duration(ret), NflogGroup: -1,
		Actions: EffectiveActions(cfg), Rules: EffectiveRules(cfg)}
	c.Normalize()
	return c
}

// Logging's paths. flintwall-logd carries them out, with the core stopped as well (A-302).
const (
	LoggingSettingsPath = "/system/logging/settings"
	LoggingActionPath   = "/system/logging/action"
	LoggingRulePath     = "/system/logging/rule"
	LogPath             = "/log"
)

// BuiltinActions are the names default-rules gives actions. A row of one of these names replaces it.
var BuiltinActions = []string{"memory", "firewall", "disk"}

var logGroup = "Logging"

// TopicItem is one of a rule's topics, or one with ! in front, which it excludes.
var TopicItem = sample(schema.Canonical(32, func(s string) (string, error) {
	if !logd.KnownTopic(strings.TrimPrefix(s, "!")) {
		return "", errString("must be a topic, or ! and a topic: " + strings.Join(logd.Topics, ", "))
	}
	return s, nil
}), "auth")

type errString string

func (e errString) Error() string { return string(e) }

var actionName = schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9_-]*$`, "must be letters, digits, - and _, starting with a letter or digit")

var diskFileName = schema.Matching(64, `^[A-Za-z0-9][A-Za-z0-9._-]*$`, "must be a file name: letters, digits, dots, - and _")

// SeverityType is a syslog level.
var SeverityType = schema.Enum(logd.SeverityNames...)

// FacilityType is a syslog facility.
var FacilityType = schema.Enum(logd.FacilityNames...)

// LoggingSettings is box-wide logging.
var LoggingSettings = schema.Object{
	Path: LoggingSettingsPath, Title: "Logging settings", Kind: schema.Singleton,
	Help: "Box-wide logging: what the built-in rules do, how long logs are kept, and what goes in each remote message. flintwall-logd keeps the last of these it was given, and works by them with the core stopped.",
	Fields: []schema.Field{
		{Name: "default-rules", Type: schema.Bool, Default: true, Impact: live, Group: logGroup,
			Help: "The built-in actions memory, firewall and disk, with rules sending everything but the firewall and connections to memory and disk, and the firewall to its own memory. An action of your own with one of those names replaces the built-in one."},
		{Name: "retention", Type: schema.Duration(time.Hour, 3650*24*time.Hour), Default: "30d", Impact: live, Group: logGroup,
			Help: "Rotated disk files older than this are removed. The file being written never is."},
		{Name: "session-history", Type: schema.Int(10, 100000), Default: 1000, Impact: live, Group: logGroup,
			Help: "Sessions kept per PPPoE or L2TP client."},
		{Name: "hostname", Type: schema.String(253), Impact: live, Group: logGroup,
			Help: "The host name in each remote message. Empty is /system/identity's name."},
		{Name: "timestamp-precision", Type: schema.Enum("seconds", "milliseconds", "microseconds"), Default: "milliseconds", Impact: live, Group: logGroup,
			Help: "How finely RFC 5424 and GELF give the time. RFC 3164 and CEF's header have whole seconds."},
		{Name: "kernel-messages", Type: schema.Bool, Default: true, Impact: live, Group: logGroup,
			Help: "Read the kernel's log, under topic system. The firewall's lines with log-target=kernel come in either way."},
		{Name: "src-address", Type: AddressOrInterface, Impact: live, Group: logGroup,
			Help: "The source address for remote actions that don't set their own: an address of this box, or an interface's name, whose address of the collector's family it follows."},
	},
	Status: []schema.StatusField{
		{Name: "logd", Type: schema.Enum("running", "not-answering"), Help: "Whether flintwall-logd answers.", Watchable: true},
		{Name: "config-revision", Type: schema.Gauge("count"), Help: "The commit whose logging config logd is running. 0 is logd's own defaults."},
		{Name: "config-in-sync", Type: schema.Bool, Help: "Whether logd runs the config the running revision makes."},
		{Name: "nflog-group", Type: schema.Gauge("count"), Help: "The firewall's NFLOG group logd reads, -1 for none."},
		{Name: "received-syslog", Type: schema.Counter("count"), Help: "Datagrams read from /dev/log."},
		{Name: "received-kernel", Type: schema.Counter("count"), Help: "Records read from /dev/kmsg."},
		{Name: "received-nflog", Type: schema.Counter("count"), Help: "Firewall lines read from NFLOG."},
		{Name: "received-core", Type: schema.Counter("count"), Help: "Messages the core sent."},
		{Name: "dropped-syslog-socket", Type: schema.Counter("packets"), Help: "Datagrams from /dev/log dropped because logd was behind. A writer is never held up instead.", Watchable: true},
		{Name: "dropped-kernel", Type: schema.Counter("count"), Help: "Kernel records lost: the kernel's ring moved past them before they were read, or logd was behind.", Watchable: true},
		{Name: "dropped-nflog", Type: schema.Counter("count"), Help: "Firewall lines lost, counted from the gap in NFLOG's sequence numbers.", Watchable: true},
		{Name: "dropped-core", Type: schema.Counter("count"), Help: "The core's own messages dropped while logd wasn't taking them.", Watchable: true},
		{Name: "unmatched", Type: schema.Counter("count"), Help: "Messages no enabled rule sent anywhere."},
		{Name: "dropped-no-action", Type: schema.Counter("count"), Help: "Deliveries lost because the action they were owed to was being replaced by a configuration change and the lines held for it while it was reopened had passed their limit. A message counts once for each action it was owed to, so the total can be more than the messages. Lines held for a replaced action are delivered to the new one, in order, and are not counted.", Watchable: true},
		{Name: "requests-refused", Type: schema.Counter("count"), Help: "Requests to logd's sockets refused unserved: over a limit (16 MiB a line, 10,000 entries, nesting 64 deep), unreadable, or from a sender who may not make them. A refused submit's messages are lost.", Watchable: true},
		{Name: "syslog-truncated", Type: schema.Counter("count"), Help: "Datagrams from /dev/log longer than logd reads (256 KiB), cut by the kernel. They are kept, cut and marked, not dropped.", Watchable: true},
		{Name: "sequence-write-errors", Type: schema.Counter("count"), Help: "Reservations of logd's sequence numbers (entry ids, and what remote actions number their records with) that could not be written to the state dataset, because it is full or read-only. Numbers given out since could be given again after a crash, and a collector would see them twice.", Watchable: true},
		{Name: "read-replies-cut", Type: schema.Counter("count"), Help: "Log reads whose reply was cut off because the reader hadn't taken it 10 s after it began: a disk search's turn is held while its reply is written, so a stalled reader can't keep it."},
		{Name: "searches-refused", Type: schema.Counter("count"), Help: "Log searches of disk actions refused because another had run for 5 s while they waited: one runs at a time."},
		{Name: "search-lines-skipped", Type: schema.Counter("count"), Help: "Lines in disk actions' files over 16 MiB, skipped by searches, which read a line at a time. Each search counts what it skipped."},
		{Name: "worker-restarts", Type: schema.Counter("count"), Help: "Times logd's worker, which reads and routes every message, stopped and was started again since the service started. What it held in memory and had not written was lost each time. An alarm for ten minutes after each.", Watchable: true},
		{Name: "worker-memory-limit", Type: schema.Gauge("bytes"), Help: "The most memory, in bytes of address space, logd's worker may map: half the box's memory, at least 1 GiB, set when the service starts and not a setting. A worker that passes it stops (aborted) and loses what its queues held, so a configuration whose remote queues and memory actions could hold more than this is too large for the box.", Watchable: true},
		{Name: "worker-last-exit", Type: schema.String(256), Help: "How the worker last stopped, as exit status or signal. A bad system call is its system call filter stopping a call it never makes; aborted is most often an allocation past its memory limit, half the box's memory. Empty when it never stopped."},
		{Name: "search-priority", Type: schema.String(1024), Help: "What the last log search ran at: idle (SCHED_IDLE, and idle I/O priority), or what was refused and why. Empty before the first search."},
	},
}

var remoteOnly = &schema.When{Field: "target", Is: []any{"remote"}}

// LoggingAction is where messages go.
var LoggingAction = schema.Object{
	Path: LoggingActionPath, Title: "Logging actions", Kind: schema.Collection, Key: "name",
	Help:     "Where log messages go: a ring in memory, files on the log dataset, or a remote collector by syslog, CEF or GELF over UDP, TCP or TLS.",
	Validate: validateLoggingAction,
	Fields: []schema.Field{
		{Name: "name", Type: actionName, Required: true, Impact: live, Group: logGroup, Help: "The action's name, which rules use."},
		{Name: "target", Type: schema.Enum("memory", "disk", "remote"), Required: true, Impact: live, Group: logGroup,
			Help: "memory is a ring, read by /log. disk is files under /var/log/flintwall, which survive a reboot. remote is a collector."},
		{Name: "memory-lines", Type: schema.Int(1, 65535), Default: 1000, Impact: live, Group: logGroup, When: &schema.When{Field: "target", Is: []any{"memory"}},
			Help: "Lines kept. A new size keeps the newest."},
		{Name: "disk-file-name", Type: diskFileName, Default: "log", Impact: live, Group: logGroup, When: &schema.When{Field: "target", Is: []any{"disk"}},
			Help: "The file, under /var/log/flintwall. Rotated files take .1, .2 and so on."},
		{Name: "disk-max-size", Type: schema.Size(64<<10, 1<<40), Default: "10M", Impact: live, Group: logGroup, When: &schema.When{Field: "target", Is: []any{"disk"}},
			Help: "A file's size before it's rotated."},
		{Name: "disk-file-count", Type: schema.Int(1, 65535), Default: 5, Impact: live, Group: logGroup, When: &schema.When{Field: "target", Is: []any{"disk"}},
			Help: "Files kept, the one being written among them."},
		{Name: "remote", Type: schema.HostOrIP, Impact: live, Group: logGroup, When: remoteOnly,
			Help: "The collector: an address, or a name looked up at each connection, on both families."},
		{Name: "remote-port", Type: schema.Int(1, 65535), Impact: live, Group: logGroup, When: remoteOnly,
			Help: "514, or 6514 for tls, if unset."},
		{Name: "remote-protocol", Type: schema.Enum("udp", "tcp", "tls"), Default: "udp", Impact: live, Group: logGroup, When: remoteOnly,
			Help: "udp sends each message once, as it is. tcp and tls reconnect, and queue while they can't."},
		{Name: "remote-log-format", Type: schema.Enum("rfc3164", "rfc5424", "cef", "gelf"), Default: "rfc5424", Impact: live, Group: logGroup, When: remoteOnly,
			Help: "gelf sends every field as its own, so a collector needs no extractors."},
		{Name: "src-address", Type: AddressOrInterface, Impact: live, Group: logGroup, When: remoteOnly,
			Help: "The source address: an address of this box, or an interface's name. Empty is the settings', or the route's."},
		{Name: "check-certificate", Type: schema.Bool, Default: true, Impact: live, Group: logGroup, When: remoteOnly,
			Help: "With tls, refuse a collector whose certificate doesn't verify for tls-server-name."},
		{Name: "ca-certificate", Type: schema.Ref("/system/certificate"), Impact: live, Group: logGroup, When: remoteOnly,
			Help: "With tls, the /system/certificate CA the collector's certificate must chain to, in place of the system's certificate authorities. The row must be marked trusted."},
		{Name: "tls-server-name", Type: schema.HostOrIP, Impact: live, Group: logGroup, When: remoteOnly,
			Help: "The name the collector's certificate must have. Empty is remote."},
		{Name: "syslog-facility", Type: FacilityType, Default: "daemon", Impact: live, Group: logGroup,
			Help: "The facility in each message's priority. A rule can set its own."},
		{Name: "udp-max-size", Type: schema.Int(480, 65000).In("bytes"), Default: 2048, Impact: live, Group: logGroup, When: remoteOnly,
			Help: "The longest datagram sent. Longer syslog is cut and counted in truncated, as fragments get lost. GELF is chunked instead."},
		{Name: "rate-limit", Type: schema.Int(0, 1000000).In("count/s"), Default: 0, Impact: live, Group: logGroup,
			Help: "Messages a second this action takes, 0 for no limit. What it drops is counted, and said once a minute."},
		{Name: "rate-limit-burst", Type: schema.Int(0, 100000000).In("count"), Impact: live, Group: logGroup,
			Help: "How many at once, past the rate. 10 times rate-limit if unset."},
		{Name: "queue-size", Type: schema.Int(1, 1000000).In("count"), Default: 10000, Impact: live, Group: logGroup, When: remoteOnly,
			Help: "Messages held in memory while the collector can't take them. The oldest go first, counted, and the gap is said where it was."},
		{Name: "queue-to-disk", Type: schema.Bool, Default: false, Impact: live, Group: logGroup, When: remoteOnly,
			Help: "Hold the queue on the log dataset instead, through an outage or a reboot, sent later with the original times. tcp and tls only."},
		{Name: "queue-disk-max", Type: schema.Size(1<<20, 1<<40), Default: "256M", Impact: live, Group: logGroup, When: remoteOnly,
			Help: "The queue on disk's limit. The oldest goes first when full, counted, so the gap is visible."},
		{Name: "comment", Type: schema.String(1024), Impact: live, Group: "General", Help: "A note for operators. Has no effect."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: "General", Help: "Keep the action, but send nothing to it."},
	},
	Status: []schema.StatusField{
		{Name: "messages-sent", Type: schema.Counter("count"), Help: "Delivered: kept in memory, written to disk, or acknowledged by the collector's TCP."},
		{Name: "dropped-rate-limit", Type: schema.Counter("count"), Help: "Dropped by rate-limit.", Watchable: true},
		{Name: "dropped-queue-full", Type: schema.Counter("count"), Help: "Dropped from a full queue, oldest first.", Watchable: true},
		{Name: "queued", Type: schema.Gauge("count"), Help: "Waiting to be delivered."},
		{Name: "queued-on-disk", Type: schema.Gauge("bytes"), Help: "The queue's size on disk."},
		{Name: "oldest-queued", Type: schema.String(64), Help: "When the oldest waiting message was logged: how far behind delivery is."},
		{Name: "queue-depth", Type: schema.Gauge("count"), Help: "The same as queued."},
		{Name: "send-errors", Type: schema.Counter("count"), Help: "Sends that failed.", Watchable: true},
		{Name: "connect-errors", Type: schema.Counter("count"), Help: "Connections that could not be made: refused, no route, a name that does not resolve, a certificate that does not verify."},
		{Name: "unconnected-seconds", Type: schema.Timespan("s"), Help: "tcp and tls only, while messages wait: how long the action has been away from its collector. After five minutes it is an alarm."},
		{Name: "truncated", Type: schema.Counter("count"), Help: "UDP messages cut at udp-max-size."},
		{Name: "connected", Type: schema.Bool, Help: "Whether a connection to the collector is up.", Watchable: true},
		{Name: "remote-address", Type: schema.String(64), Help: "The collector's address and port in use."},
		{Name: "sequence", Type: schema.Gauge("count"), Help: "The last sequence number given, which each message carries so a collector sees a gap."},
		{Name: "last-error", Type: schema.String(1024), Help: "The last thing that went wrong, and when."},
		{Name: "last-sent", Type: schema.String(64), Help: "When a message was last delivered to the collector."},
		{Name: "disk-used", Type: schema.Gauge("bytes"), Help: "The action's files, together."},
		{Name: "write-errors", Type: schema.Counter("count"), Help: "Writes to disk that failed.", Watchable: true},
		{Name: "retention-removed", Type: schema.Counter("count"), Help: "Rotated files removed because they were older than the retention."},
		{Name: "retention-held", Type: schema.Bool, Help: "Whether old files are being kept past their retention because the clock looks wrong: it moved forward by more than it should have, or most of the files seem old at once. It ends when the clock is put right, or after a day.", Watchable: true},
	},
	Actions: []schema.Action{
		{Name: "test", Scope: schema.ScopeRow, Help: "Sends one test message through this action."},
		{Name: "clear", Impact: schema.ImpactDestroys, Scope: schema.ScopeRow, Help: "Empties a memory action, or deletes a disk action's rotated files."},
		{Name: "show", Needs: "read", Also: []schema.Need{{Perm: "read", Path: "/log"}}, ReadOnly: true, Shows: schema.ShowsTable, ShowsKey: "lines", Columns: []string{"time", "severity", "topic", "object", "event", "message", "fields"}, Scope: schema.ScopeRow, Help: "Reads a memory or disk action. It is the log's lines, so it needs read on /log too.", Args: []schema.Field{
			{Name: "limit", Type: schema.Int(1, 100000), Default: 100, Help: "The newest this many."},
			{Name: "text", Type: schema.String(256), Help: "Only lines holding this."},
		}},
	},
}

// LoggingRule sends messages to an action.
var LoggingRule = schema.Object{
	Path: LoggingRulePath, Title: "Logging rules", Kind: schema.Collection,
	Help:     "Sends messages, by topic and severity, to an action. Every matching rule fires, and an action gets a message once however many rules send it there.",
	Validate: validateLoggingRule,
	Fields: []schema.Field{
		{Name: "topics", Type: schema.Set(TopicItem, 64), Impact: live, Group: logGroup,
			Help: "Topics this rule takes, any of them. Empty is all. ! in front excludes one."},
		{Name: "severity", Type: SeverityType, Default: "info", Impact: live, Group: logGroup, Help: "The least severe level taken."},
		{Name: "action", Type: actionName, Required: true, Impact: live, Group: logGroup,
			Help: "The action, by name: a row of /system/logging/action, or a built-in one with default-rules=yes."},
		{Name: "syslog-facility", Type: schema.Enum(append([]string{"action"}, logd.FacilityNames...)...), Default: "action", Impact: live, Group: logGroup,
			Help: "The facility for what this rule sends. action is the action's own."},
		{Name: "comment", Type: schema.String(1024), Impact: live, Group: "General", Help: "A note for operators. Has no effect."},
		{Name: "disabled", Type: schema.Bool, Default: false, Impact: live, Group: "General", Help: "Keep the rule, but match nothing."},
	},
	Status: []schema.StatusField{
		{Name: "matched", Type: schema.Counter("count"), Help: "Messages this rule has matched since logd started."},
	},
}

// Log is the /log view: what happened, and when, read from logd.
var Log = schema.Object{
	Path: LogPath, Title: "System log", Kind: schema.Collection, View: true,
	Help: "What happened, and when: every memory and disk action's lines, newest last, searchable by time, topic, severity, object, event and text. Read from flintwall-logd, so it's there with the core restarted, and a disk action's lines survive a reboot. A container's output (topic container) can hold the secrets the box passes in, so it is read with backup-secrets only: without it those lines are left out, and the answer says how many.",
	Status: []schema.StatusField{
		{Name: "time", Type: schema.String(64), Help: "When it was logged, UTC."},
		{Name: "topic", Type: schema.String(32), Help: "The topic the line belongs to, such as firewall or system, which the /system/logging/rule rows use to choose where it goes."},
		{Name: "severity", Type: SeverityType, Help: "How serious it is, as a syslog level, from emergency down to debug."},
		{Name: "object", Type: schema.String(256), Help: "The interface, peer, rule or other object the line is about. Empty when it isn't about one."},
		{Name: "event", Type: schema.String(64), Help: "A stable name for what happened, such as session-down, which stays the same when the wording of the message changes."},
		{Name: "message", Type: schema.FromNetwork(schema.String(8192)), Help: "The line's text, as written."},
		{Name: "fields", Type: schema.FromNetwork(schema.String(8192)), Help: "Extra details the event carries, as key=value pairs, such as the interface or address involved."},
		{Name: "program", Type: schema.String(64), Help: "What sent it: a daemon's syslog tag, kernel, or flintwalld (the Flintwall core)."},
		{Name: "pid", Type: schema.ID, Help: "The process id the sender gave. Left out when it gave none."},
		{Name: "uid", Type: schema.ID, Help: "The sender's real user number, read from the socket's credentials, so a program's own tag can't forge it. Left out when unknown."},
		{Name: "source", Type: schema.Enum("syslog", "kernel", "nflog", "core", "logd"), Help: "How the line reached the log: syslog (a daemon), kernel (the kernel log), nflog (a firewall rule's packet log), core (the Flintwall core) or logd (the log service itself)."},
	},
}

// LoggingObjects are logging's object types.
var LoggingObjects = []*schema.Object{&LoggingSettings, &LoggingAction, &LoggingRule, &Log, &Audit}

// isLiteralAddr says whether a remote is an IPv4 or IPv6 address rather than a name.
func isLiteralAddr(s string) bool {
	_, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return err == nil
}

var rotatedSuffix = regexp.MustCompile(`\.[0-9]+$`)

// sameDiskFile says whether two disk actions' file names are one file: equal, or one is the
// other's rotated file (logd renames name to name.1, name.2 and so on).
func sameDiskFile(a, b string) bool {
	return a == b || rotatedSuffix.ReplaceAllString(a, "") == b || rotatedSuffix.ReplaceAllString(b, "") == a
}

func validateLoggingAction(c *schema.RowCheck) {
	target := c.Get("target").Str()
	name := c.Get("name").Str()
	switch target {
	case "remote":
		if c.Row.Get("remote").IsZero() {
			c.Error("E-LOG-1", "remote", "required", "a remote action needs remote")
		}
		proto := c.Get("remote-protocol").Str()
		if c.Get("queue-to-disk").Bool() && proto == "udp" {
			c.Error("E-LOG-2", "queue-to-disk", "udp", "queue-to-disk needs tcp or tls: UDP is sent as it is")
		}
		if proto == "tls" && c.Get("check-certificate").Bool() && c.Row.Get("tls-server-name").IsZero() && isLiteralAddr(c.Get("remote").Str()) {
			c.Notice("N-LOG-1", "tls-server-name", "ip", "remote is an address: the collector's certificate has to carry it, or tls-server-name has to name what it does carry")
		}
		if proto == "tls" && !c.Get("check-certificate").Bool() {
			c.Warn("W-LOG-1", "check-certificate", "unchecked", "check-certificate=no: anyone in the path can take these logs")
		}
		if id := c.Get("ca-certificate").Str(); id != "" {
			if cr, ok := c.Config.Row("/system/certificate", id); !ok || TrustedPEM(cr) == "" {
				c.Error("E-LOG-6", "ca-certificate", "untrusted", "ca-certificate names a certificate that is missing, disabled or not marked trusted")
			}
			if proto != "tls" || !c.Get("check-certificate").Bool() {
				c.Warn("W-LOG-8", "ca-certificate", "unused", "ca-certificate is used only with tls and check-certificate=yes")
			}
		}
		if proto != "tls" {
			c.Warn("W-LOG-2", "remote-protocol", "plain", proto+" sends logs unencrypted")
		}
		if proto == "udp" && c.Get("remote-log-format").Str() == "cef" {
			c.Warn("W-LOG-3", "remote-log-format", "cef-udp", "long CEF lines over UDP are cut at udp-max-size")
		}
	case "disk":
		for _, other := range c.Config.Rows(LoggingActionPath) {
			if other.ID != c.Row.ID && other.Get("target").Str() == "disk" && sameDiskFile(other.Get("disk-file-name").Str(), c.Get("disk-file-name").Str()) {
				c.Error("E-LOG-3", "disk-file-name", "unique", "another disk action writes "+other.Get("disk-file-name").Str()+", which is this one's file or a rotated copy of it")
			}
		}
		if !defaultRulesOff(c.Config) && sameDiskFile(c.Get("disk-file-name").Str(), "log") && name != "disk" {
			c.Error("E-LOG-3", "disk-file-name", "unique", "the built-in disk action writes log; pick another name, or call this action disk to replace it")
		}
	}
}

func defaultRulesOff(cfg *schema.Config) bool {
	r := singletonRow(cfg, LoggingSettingsPath)
	return !r.Get("default-rules").IsZero() && !r.Get("default-rules").Bool()
}

// ActionNamed finds an action row, or says whether a built-in one of that name is in effect.
func ActionNamed(cfg *schema.Config, name string) (schema.Row, bool, bool) {
	for _, r := range cfg.Rows(LoggingActionPath) {
		if r.Get("name").Str() == name {
			return r, true, false
		}
	}
	return schema.Row{}, false, !defaultRulesOff(cfg) && slices.Contains(BuiltinActions, name)
}

func validateLoggingRule(c *schema.RowCheck) {
	name := c.Get("action").Str()
	row, isRow, builtin := ActionNamed(c.Config, name)
	if !isRow && !builtin {
		c.Error("E-LOG-4", "action", "exists", "no action is called "+name)
		return
	}
	if isRow && row.Get("disabled").Bool() && !c.Get("disabled").Bool() {
		c.Warn("W-LOG-4", "action", "disabled", "action "+name+" is disabled, so this rule sends nothing")
	}
}

// QueuedLineBytes is what one queued or remembered line is taken to weigh, for W-LOG-7: an estimate.
// Measured 840 to 970 bytes for firewall lines of fifteen fields, so 1 KiB; a longer line weighs more.
const QueuedLineBytes = 1024

// WorkerMemoryLimit is the address space logd's worker may map on a box with total bytes of memory:
// half of it, at least 1 GiB (A-3285). The service computes the same in rust/logd/src/sys.rs
// (worker_memory_default), which is where the limit is set; the image passes no override, so this is
// that figure.
func WorkerMemoryLimit(total uint64) uint64 { return max(total/2, 1<<30) }

// BoxMemory is the box's memory in bytes, 0 where it can't be read (a check then says nothing). Tests
// replace it.
var BoxMemory = func() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for _, l := range strings.Split(string(b), "\n") {
		if rest, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			if f := strings.Fields(rest); len(f) > 0 {
				n, _ := strconv.ParseUint(f[0], 10, 64)
				return n << 10
			}
		}
	}
	return 0
}

// spoolStagedLines is the most records a spooled remote action holds in memory, waiting for the
// spool's writer: STAGE_MAX in rust/logd/src/remote.rs. logd also bounds them by weight at 1 KiB a record
// (STAGE_MAX_BYTES), so at QueuedLineBytes this is a bound and not only an estimate.
const spoolStagedLines = 16384

// queuedLines is the lines the enabled actions could hold at once: queue-size for each remote action,
// memory-lines for each memory action.
func queuedLines(cfg *schema.Config) uint64 {
	var n uint64
	for _, a := range EffectiveActions(cfg) {
		if a.Disabled {
			continue
		}
		switch a.Target {
		case "remote":
			if a.QueueToDisk {
				// logd makes a spool and no memory queue: what it holds in memory is the records
				// staged for the spool's writer (STAGE_MAX in logd's remote.rs)
				n += spoolStagedLines
			} else {
				n += uint64(max(a.QueueSize, 0))
			}
		case "memory":
			n += uint64(max(a.MemoryLines, 0))
		}
	}
	return n
}

// LoggingLint is the whole-config rules for logging.
func LoggingLint(c *schema.LintCheck) {
	// W-LOG-7: the queues could hold more than half the worker's limit (LOGD-MEMORY-WARN-1).
	if total := BoxMemory(); total > 0 {
		limit := WorkerMemoryLimit(total)
		if est := queuedLines(c.Config) * QueuedLineBytes; est > limit/2 {
			c.Warn(schema.Problem{Code: "W-LOG-7", Path: LoggingActionPath, Rule: "queue-memory",
				Message: fmt.Sprintf("full queues could hold about %d MiB (an estimate of 1 KiB a line), over half of the %d MiB logging's worker may use on this box; a worker that passes its limit stops and loses what its queues held, so lower queue-size on remote actions or memory-lines on memory actions",
					est>>20, limit>>20)})
		}
	}
	// An action in use can't go.
	for _, r := range c.Config.Rows(LoggingRulePath) {
		name := r.Get("action").Str()
		if c.Previous == nil {
			break
		}
		if _, isRow, builtin := ActionNamed(c.Config, name); isRow || builtin {
			continue
		}
		if _, was, _ := ActionNamed(c.Previous, name); was {
			c.Error(schema.Problem{Code: "E-LOG-5", Path: LoggingActionPath, Rule: "in-use", Message: "action " + name + " is still used by a rule"})
		}
	}
	durable := map[string]bool{}
	firewallToUnlimitedDisk := false
	connectionOverUDP := ""
	for _, r := range EffectiveRules(c.Config) {
		a, ok := effectiveAction(c.Config, r.Action)
		if !ok || a.Disabled || r.Disabled {
			continue
		}
		takes := r.Takes
		if a.Target == "disk" || a.Target == "remote" && a.Protocol != "udp" {
			for _, t := range []string{"auth", "commit"} {
				if takes(t) {
					durable[t] = true
				}
			}
		}
		if a.Target == "disk" && a.RateLimit == 0 && takes("firewall") {
			firewallToUnlimitedDisk = true
		}
		if a.Target == "remote" && a.Protocol == "udp" && takes("connection") {
			connectionOverUDP = a.Name
		}
	}
	for _, t := range []string{"auth", "commit"} {
		if !durable[t] {
			c.Warn(schema.Problem{Code: "W-LOG-5", Path: LoggingRulePath, Rule: "durable", Message: "no enabled rule sends " + t + " anywhere durable: to disk, or to tcp or tls"})
		}
	}
	if firewallToUnlimitedDisk {
		c.Warn(schema.Problem{Code: "W-LOG-6", Path: LoggingRulePath, Rule: "firewall-disk", Message: "the firewall topic goes to a disk action with no rate-limit, so a port scan could fill the log dataset"})
	}
	if connectionOverUDP != "" {
		c.Warn(schema.Problem{Code: "W-FW-45", Path: LoggingRulePath, Rule: "connection-udp",
			Message: "the connection topic goes to " + connectionOverUDP + " over UDP, which can lose records with nothing to say so; tcp or tls with queue-to-disk keeps them"})
	}
}

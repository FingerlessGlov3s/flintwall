// Package logging is the core's side of flintwall-logd (A-302): it sends logd the config the running
// revision makes, reads logd's counters for status and alarms, and answers /log from it. logd does the
// logging, with or without the core.
package logging

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/logd"
	"flintwall.org/flintwall/internal/paging"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	fwschema "flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
)

// Client is what this subsystem needs of logd. *logd.Client is the real one.
type Client interface {
	GetConfig(ctx context.Context) (logd.Config, error)
	SetConfig(ctx context.Context, c logd.Config) (string, error)
	Status(ctx context.Context) (logd.Status, error)
	Read(ctx context.Context, f logd.Filter) ([]logd.Entry, error)
	Act(ctx context.Context, action, verb string) error
}

// Options say how to reach logd.
type Options struct {
	Client Client
	// Reads is a second connection for reading the log (/log, show, recent-log). A search of the
	// disk can take the whole of a call's time, and a client makes one call at a time, so status,
	// alarms and a commit's verify would wait behind it on the one connection. Nil reads
	// on Client.
	Reads Client
	// Kept is logd's kept config, read when logd isn't answering, so a commit that doesn't change
	// logging isn't held up by it.
	Kept string
	// GroupFile is where the NFLOG group logd may bind is written for its parent, which binds no
	// other for its worker (L-14). Empty keeps no such file (logd in one process, and the tests).
	GroupFile string
	// Dropped is the core's own messages lost on their way to logd.
	Dropped func() uint64
	// Version is the image's, for CEF's header.
	Version string
	Log     *slog.Logger
	Now     func() time.Time
}

// State is logd's config, without the revision it came with, which changes on every commit.
type State struct {
	Config logd.Config
	Hash   string
	// Answering says logd answered. When it didn't, Config is what it kept on disk.
	Answering bool
	// Group is the NFLOG group in the group file: wanted in the desired state, found in the actual one.
	Group string
}

// Subsystem is the logging subsystem.
type Subsystem struct {
	o Options

	mu    sync.Mutex
	want  string // the hash Apply last sent
	drops map[string]rise
	env   *recon.ActionEnv
}

// SetEnv gives the subsystem the running revision, for status.
func (s *Subsystem) SetEnv(env *recon.ActionEnv) {
	s.mu.Lock()
	s.env = env
	s.mu.Unlock()
}

// runningHash is the running revision's logging config and its number, if the engine's there.
func (s *Subsystem) runningHash() (string, int, bool) {
	s.mu.Lock()
	env := s.env
	s.mu.Unlock()
	if env == nil || env.Running == nil {
		return "", 0, false
	}
	e := env.Running()
	if e == nil {
		return "", 0, false
	}
	rev := 0
	if env.Revision != nil {
		rev = env.Revision()
	}
	return hashOf(Compose(e.Config, s.o.Version)), rev, true
}

type rise struct {
	value uint64
	at    time.Time
}

// New returns the subsystem.
func New(o Options) *Subsystem {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Subsystem{o: o, drops: map[string]rise{}}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "logging" }

// DependsOn implements recon.Subsystem. logd needs nothing made first.
func (s *Subsystem) DependsOn() []string { return nil }

func hashOf(c logd.Config) string {
	c.Revision = 0
	return c.Hash()
}

// RuleActions are what each firewall rule does, by the name its log prefix carries. A name two rules
// share with different actions is left out, as the line can't say which.
func RuleActions(c *schema.Config) map[string]string {
	out := map[string]string{}
	bad := map[string]bool{}
	for _, r := range c.Rows(fwschema.RulePath) {
		name := r.Get("name").Str()
		if name == "" {
			name = r.ID
		}
		act := fwschema.Get(&fwschema.Rule, r, "action").Str()
		if have, ok := out[name]; ok && have != act {
			bad[name] = true
		}
		out[name] = act
	}
	for n := range bad {
		delete(out, n)
	}
	return out
}

// Compose is logd's config from a running config: logging's rows, the firewall's group, the rules'
// actions by name, and the box's name. Pure.
func Compose(c *schema.Config, version string) logd.Config {
	cfg := system.LogdConfig(c)
	set := fwschema.Singleton(c, fwschema.SetPath)
	cfg.NflogGroup = -1
	if fwschema.Get(&fwschema.Settings, set, "log-target").Str() == "nflog" {
		cfg.NflogGroup = int(fwschema.Get(&fwschema.Settings, set, "log-group").Int())
	}
	cfg.RuleActions = RuleActions(c)
	if cfg.Hostname == "" {
		if r, ok := c.Row(system.Identity.Path, schema.SingletonID); ok {
			cfg.Hostname = r.Get("name").Str()
		}
		if cfg.Hostname == "" {
			cfg.Hostname = "flintwall"
		}
	}
	cfg.Version = version
	return cfg
}

// Desired implements recon.Subsystem.
func (s *Subsystem) Desired(e *schema.Effective) (recon.State, error) {
	cfg := Compose(e.Config, s.o.Version)
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("logging config: %w", err)
	}
	return State{Config: cfg, Hash: hashOf(cfg), Answering: true, Group: strconv.Itoa(cfg.NflogGroup)}, nil
}

func (s *Subsystem) group() string {
	if s.o.GroupFile == "" {
		return ""
	}
	return logd.ReadGroupFile(s.o.GroupFile)
}

// Actual implements recon.Subsystem. logd not answering isn't an error here: what it kept on disk is
// what it's running, or will run when it's back, so a commit that doesn't touch logging goes ahead.
func (s *Subsystem) Actual(ctx context.Context) (recon.State, error) {
	cfg, err := s.o.Client.GetConfig(ctx)
	if err == nil {
		return State{Config: cfg, Hash: hashOf(cfg), Answering: true, Group: s.group()}, nil
	}
	if !errors.Is(err, logd.ErrUnreachable) {
		return nil, err
	}
	kept, ok, kerr := readKept(s.o.Kept)
	if kerr != nil || !ok {
		kept = logd.Defaults()
		kept.Normalize()
	}
	return State{Config: kept, Hash: hashOf(kept), Group: s.group()}, nil
}

func dirOf(p string) string {
	if i := strings.LastIndexAny(p, `/\`); i >= 0 {
		return p[:i]
	}
	return "."
}

func summary(c logd.Config) string {
	var names []string
	for _, a := range c.Actions {
		names = append(names, a.Name+"="+a.Target)
	}
	return fmt.Sprintf("%d actions (%s), %d rules, nflog group %d", len(c.Actions), strings.Join(names, " "), len(c.Rules), c.NflogGroup)
}

// Plan implements recon.Subsystem. Only a change to the config is an op: logd leaves every action
// that didn't change alone.
func (s *Subsystem) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(State)
	if actual != nil && actual.(State).Hash == d.Hash && (s.o.GroupFile == "" || actual.(State).Group == d.Group) {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "flintwall-logd config", Detail: summary(d.Config), Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem: logd's own checks, before anything's sent.
func (s *Subsystem) Check(_ context.Context, ops []recon.Op) error {
	for _, op := range ops {
		c := op.Data.(State).Config
		if err := c.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Apply implements recon.Subsystem. A config logd refuses fails the commit. If logd isn't answering,
// the config is written where logd keeps it, so it starts with this one, and the alarm says logd
// isn't answering: a stopped logd mustn't stop a firewall change, and what it runs next is still the
// committed config (A-431).
func (s *Subsystem) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		d := op.Data.(State)
		cfg := d.Config
		// The group is said to logd's parent first, as the worker asks it for the socket as soon as it
		// has the config (L-14)
		var gerr error
		if s.o.GroupFile != "" {
			gerr = logd.WriteGroupFile(s.o.GroupFile, cfg.NflogGroup)
		}
		if _, err := s.o.Client.SetConfig(ctx, cfg); err != nil {
			if !errors.Is(err, logd.ErrUnreachable) {
				return fmt.Errorf("flintwall-logd refused the config: %w", err)
			}
			if s.o.Kept == "" {
				return fmt.Errorf("flintwall-logd isn't answering, and there's nowhere to keep its config: %w", err)
			}
			if werr := keep(s.o.Kept, cfg); werr != nil {
				return fmt.Errorf("flintwall-logd isn't answering (%v), and its config couldn't be kept for it: %w", err, werr)
			}
			s.o.Log.Warn("flintwall-logd isn't answering, so its config is kept for its next start", "error", err, "topic", "logging")
		} else if gerr != nil {
			return fmt.Errorf("could not say which NFLOG group logd may bind, so it cannot bind the firewall's log group: %w", gerr)
		}
		s.mu.Lock()
		s.want = d.Hash
		s.mu.Unlock()
	}
	return nil
}

// Verify implements recon.Subsystem. A logd that's gone is reported, not undone: logging isn't
// must-hold, and logd carries on by its kept config.
func (s *Subsystem) Verify(ctx context.Context, desired recon.State) []recon.Drift {
	d := desired.(State)
	s.mu.Lock()
	s.want = d.Hash
	s.mu.Unlock()
	if s.o.GroupFile != "" {
		if g := s.group(); g != d.Group {
			return []recon.Drift{{Object: "flintwall-logd nflog group", Want: d.Group, Got: g}}
		}
	}
	got, err := s.o.Client.GetConfig(ctx)
	if err != nil {
		return []recon.Drift{{Object: "flintwall-logd", Field: "answering", Want: "yes", Got: err.Error()}}
	}
	if h := hashOf(got); h != d.Hash {
		return []recon.Drift{{Object: "flintwall-logd config", Want: d.Hash, Got: h}}
	}
	return nil
}

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string {
	return []string{system.LoggingSettingsPath, system.LoggingActionPath, system.LoggingRulePath}
}

// Status implements recon.StatusSource.
func (s *Subsystem) Status(ctx context.Context, row schema.EffRow) (map[string]any, error) {
	st, err := s.o.Client.Status(ctx)
	if row.Path() == system.LoggingSettingsPath {
		out := map[string]any{"logd": "not-answering"}
		if s.o.Dropped != nil {
			out["dropped-core"] = s.o.Dropped()
		}
		if err != nil {
			return out, nil
		}
		s.mu.Lock()
		want := s.want
		s.mu.Unlock()
		cfg, _ := s.o.Client.GetConfig(ctx)
		have := hashOf(cfg)
		out["logd"] = "running"
		if h, rev, ok := s.runningHash(); ok {
			want = h
			out["config-revision"] = 0
			if h == have {
				out["config-revision"] = rev
			}
		}
		out["config-in-sync"] = want != "" && have == want
		out["nflog-group"] = cfg.NflogGroup
		for _, src := range logd.Sources {
			out["received-"+src] = st.Received[src]
		}
		out["dropped-syslog-socket"], out["dropped-kernel"], out["dropped-nflog"] = st.Dropped["syslog"], st.Dropped["kernel"], st.Dropped["nflog"]
		out["unmatched"] = st.Unmatched
		out["dropped-no-action"] = st.NoAction
		out["requests-refused"] = st.Refused
		out["syslog-truncated"] = st.SyslogTruncated
		out["sequence-write-errors"] = st.SequenceWriteErrors
		out["read-replies-cut"] = st.ReadRepliesCut
		out["searches-refused"] = st.SearchesRefused
		out["search-lines-skipped"] = st.SearchLinesSkipped
		out["search-priority"] = st.SearchPriority
		out["worker-restarts"] = st.WorkerRestarts
		out["worker-memory-limit"] = st.WorkerMemoryLimit
		out["worker-last-exit"] = st.WorkerLastExit
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	if row.Path() == system.LoggingRulePath {
		return map[string]any{"matched": st.Rules[row.ID]}, nil
	}
	a := st.Actions[row.Get("name").Str()]
	out := map[string]any{}
	for k, v := range a {
		switch k {
		case "target", "file", "lines", "setup-errors", "setup-error":
		default:
			out[k] = v
		}
	}
	return out, nil
}

// Alerts implements recon.Alerter: logd not answering, its config not the running one, and any drop
// counter that rose in the last ten minutes. Nothing silent, for the log itself.
func (s *Subsystem) Alerts(ctx context.Context, desired recon.State) []recon.Alert {
	st, err := s.o.Client.Status(ctx)
	if err != nil {
		return []recon.Alert{{Kind: "logd-not-answering", Detail: "flintwall-logd isn't answering: logs go nowhere until it's back. " + err.Error()}}
	}
	var out []recon.Alert
	if d, ok := desired.(State); ok {
		if cfg, err := s.o.Client.GetConfig(ctx); err == nil && hashOf(cfg) != d.Hash {
			out = append(out, recon.Alert{Kind: "logd-config", Detail: "flintwall-logd isn't running the logging config of the running revision"})
		}
	}
	if st.ConfigErr != "" {
		out = append(out, recon.Alert{Kind: "logd-kept-config", Detail: "flintwall-logd couldn't use its kept config, and runs its defaults: " + st.ConfigErr})
	}
	// An action logd could not make keeps nothing and sends nothing: it is an alarm while it lasts,
	// and a forward to it is refused.
	for _, name := range slices.Sorted(maps.Keys(st.Actions)) {
		if why, _ := st.Actions[name]["setup-error"].(string); why != "" {
			out = append(out, recon.Alert{Kind: "logd-action:" + name, Detail: "flintwall-logd couldn't make the log action " + name + ", so what is sent to it is not kept or delivered, and audit copies to it are refused: " + why})
		}
	}
	now := s.o.Now()
	// The worker died and was started again: what it held in memory is gone. An alarm for ten
	// minutes from the start of the worker now running, which logd's own status gives, so a core
	// started meanwhile still raises it (A-3044). The ten minutes are the worker's own monotonic
	// count, not two wall clocks that a time sync may have stepped between.
	if st.WorkerRestarts > 0 && time.Duration(st.UptimeMS)*time.Millisecond < 10*time.Minute {
		out = append(out, recon.Alert{Kind: "logd-worker-restarted", Detail: fmt.Sprintf(
			"flintwall-logd's worker stopped (%s) and was started again (worker restarts since the service started: %d): what it held in memory and had not written was lost",
			st.WorkerLastExit, st.WorkerRestarts)})
	}
	// A tcp or tls action that has been away from its collector with lines waiting is an alarm
	// while it lasts: the lines sit in the worker's memory, which a restart empties, or in its spool
	// on disk, which keeps them. The time is logd's own monotonic count, and goes on
	// across a remake for the same collector.
	spooled := map[string]bool{}
	if d, ok := desired.(State); ok {
		for _, a := range d.Config.Actions {
			spooled[a.Name] = a.QueueToDisk
		}
	}
	for _, name := range slices.Sorted(maps.Keys(st.Actions)) {
		a := st.Actions[name]
		if _, has := a["unconnected-seconds"]; !has {
			continue
		}
		secs := toUint(a["unconnected-seconds"])
		if secs < uint64(collectorAwayAfter/time.Second) {
			continue
		}
		why, _ := a["last-error"].(string)
		where := "in memory, which a restart of logging empties"
		if spooled[name] || toUint(a["queued-on-disk"]) > 0 {
			where = "in its queue on disk, which a restart keeps"
		}
		out = append(out, recon.Alert{Kind: "logd-collector:" + name, Detail: fmt.Sprintf(
			"flintwall-logd has not reached the collector of the log action %s for %d minutes, and %d messages are waiting %s: %s",
			name, secs/60, toUint(a["queued"]), where, why)})
	}
	// The kept sequence file could not be used: the entry ids started again, so a reader that follows
	// with after shows nothing new until they pass where they were. For ten minutes of the worker's own
	// time, as a restart is.
	if st.SequenceReadErrors > 0 && time.Duration(st.UptimeMS)*time.Millisecond < 10*time.Minute {
		out = append(out, recon.Alert{Kind: "logd-sequence", Detail: "flintwall-logd couldn't use its kept sequence file, so the numbers on the log's entries started again: a reader that follows the log by number may show nothing new for a while, and a collector sees each action's numbers restart"})
	}
	// A disk action holding its rotated files past their retention because the wall clock looks
	// wrong (it jumped, or most of the files seem expired at once): said while it lasts.
	for _, name := range slices.Sorted(maps.Keys(st.Actions)) {
		if held, _ := st.Actions[name]["retention-held"].(bool); held {
			out = append(out, recon.Alert{Kind: "logd-retention:" + name, Detail: "flintwall-logd is keeping the old files of the log action " + name + " past their retention, because the clock looks wrong: it moved forward by more than it should have, or most of the files seem old at once. They are removed once the clock is put right, or after a day"})
		}
	}
	counters := map[string]uint64{"syslog": st.Dropped["syslog"], "kernel": st.Dropped["kernel"], "nflog": st.Dropped["nflog"], "core": st.Dropped["core"],
		"requests-refused": st.Refused, "syslog-truncated": st.SyslogTruncated, "sequence-write-errors": st.SequenceWriteErrors}
	if s.o.Dropped != nil {
		counters["core"] += s.o.Dropped()
	}
	for name, a := range st.Actions {
		for _, k := range []string{"dropped-rate-limit", "dropped-queue-full", "send-errors", "write-errors"} {
			counters[name+" "+k] = toUint(a[k])
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// One alert for every counter that rose, in sorted order: the engine keeps one alarm to a kind, and a
	// map's order would have it name one of them, a different one from pass to pass.
	var risen []string
	for _, k := range slices.Sorted(maps.Keys(counters)) {
		v := counters[k]
		r, seen := s.drops[k]
		if seen && v > r.value {
			r.at = now
		}
		r.value = v
		s.drops[k] = r
		if !r.at.IsZero() && now.Sub(r.at) < 10*time.Minute {
			risen = append(risen, fmt.Sprintf("%s is at %d", k, v))
		}
	}
	if len(risen) > 0 {
		out = append(out, recon.Alert{Kind: "log-drops", Detail: "logging lost messages: " + strings.Join(risen, ", ")})
	}
	return out
}

// collectorAwayAfter is how long a tcp or tls action may be unconnected, with lines waiting, before
// it is an alarm.
const collectorAwayAfter = 5 * time.Minute

func toUint(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case float64:
		return uint64(x)
	case json.Number:
		n, _ := strconv.ParseUint(string(x), 10, 64)
		return n
	}
	return 0
}

// ViewPaths implements recon.ViewSource.
func (s *Subsystem) ViewPaths() []string { return []string{system.LogPath} }

// FilterOf reads /log's query.
func FilterOf(q map[string]string) (logd.Filter, error) {
	f := logd.Filter{Object: q["object"], Event: q["event"], Program: q["program"], Text: q["text"]}
	if t := q["topic"]; t != "" {
		f.Topics = strings.Split(t, ",")
	}
	if a := q["action"]; a != "" {
		f.Actions = strings.Split(a, ",")
	}
	if v := q["severity"]; v != "" {
		sev, ok := logd.ParseSeverity(v)
		if !ok {
			return f, recon.BadArg("severity", "E-LOG-10", "%q isn't one of %s", v, strings.Join(logd.SeverityNames, ", "))
		}
		f.Severity = &sev
	}
	for k, dst := range map[string]*time.Time{"since": &f.Since, "until": &f.Until} {
		if v := q[k]; v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return f, recon.BadArg(k, "E-LOG-10", "must be an RFC 3339 time")
			}
			*dst = t
		}
	}
	if v := q["limit"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return f, recon.BadArg("limit", "E-LOG-10", "must be a number above 0")
		}
		f.Limit = n
	}
	if v := q["after"]; v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return f, recon.BadArg("after", "E-LOG-10", "must be an entry's id, a whole number")
		}
		f.After = n
	}
	return f, nil
}

// Row is an entry as /log shows it.
func Row(e logd.Entry) map[string]any {
	var kv []string
	for _, f := range e.Fields {
		kv = append(kv, f.K+"="+logd.QuoteValue(f.V))
	}
	row := map[string]any{"id": strconv.FormatUint(e.ID, 10), "time": e.Time.UTC().Format(time.RFC3339Nano), "topic": e.Topic, "severity": e.Severity.String(),
		"object": e.Object, "event": e.Event, "message": e.Message, "fields": strings.Join(kv, " "), "program": e.Program, "source": e.Source}
	if e.UID != nil {
		row["uid"] = *e.UID
	}
	if e.PID > 0 {
		row["pid"] = e.PID
	}
	return row
}

// reader is the client for reading the log.
func (s *Subsystem) reader() Client {
	if s.o.Reads != nil {
		return s.o.Reads
	}
	return s.o.Client
}

// View implements recon.ViewSource.
func (s *Subsystem) View(ctx context.Context, _ string, q map[string]string) ([]map[string]any, error) {
	f, err := FilterOf(q)
	if err != nil {
		return nil, err
	}
	if pr := recon.PageRequestFrom(ctx); pr != nil {
		return nil, s.viewPage(ctx, f, pr)
	}
	es, err := s.reader().Read(ctx, f)
	if err != nil {
		return nil, logdDown(err)
	}
	out := make([]map[string]any, 0, len(es))
	for _, e := range es {
		out = append(out, Row(e))
	}
	return out, nil
}

// logWindowMax is the most entries one read of the log asks logd for, which is also the most it answers.
const logWindowMax = 100000

// viewPage is the log for a caller that pages (the API): newest first, a page at a time, backward from the
// entry the cursor stands at (A-3975). The cursor holds the time and the id of the last entry sent. logd keeps
// the newest entries of what it is asked for, so the read is bounded by the cursor's time (Until) and asks for
// a page and a few more; entries at that very time that were already sent are dropped by the page's own
// order, and the read is widened, up to logd's own most, when they were too many to leave a page.
func (s *Subsystem) viewPage(ctx context.Context, f logd.Filter, pr *recon.PageRequest) error {
	q := pr.Query
	if q.Sort != "time" || !q.Desc {
		return recon.BadArg("sort", "E-LOG-10", "the log is read newest first: use sort=-time, or none")
	}
	if _, _, ok, err := q.CursorKey(); err != nil {
		return err
	} else if ok {
		sv, _, _, _ := q.CursorKey()
		if t, err := time.Parse(time.RFC3339Nano, fmt.Sprint(sv)); err == nil && (f.Until.IsZero() || t.Before(f.Until)) {
			f.Until = t
		}
	}
	qq := q
	qq.Fields = nil
	want := q.Limit + 1
	for {
		top, err := paging.NewTop(qq, pr.Key)
		if err != nil {
			return err
		}
		f.Limit = min(want+64, logWindowMax)
		es, err := s.reader().Read(ctx, f)
		if err != nil {
			return logdDown(err)
		}
		for _, e := range es {
			top.Add(Row(e))
		}
		res := top.Result()
		if res.More || len(es) < f.Limit || f.Limit >= logWindowMax {
			res.Rows = paging.Fields(res.Rows, q, pr.Key)
			pr.Result, pr.Done = res, true
			return nil
		}
		want *= 4 // the newest entries were all at or past the cursor: look further back
	}
}

// logdDown says an error that is logd not answering is that: a daemon that isn't running, which a
// caller can wait for, and not a fault of the box.
func logdDown(err error) error {
	if errors.Is(err, logd.ErrUnreachable) {
		return recon.Unavailable("E-LOG-9", "%v", err)
	}
	if errors.Is(err, logd.ErrShareBusy) {
		return recon.Busy("E-LOG-11", "%v", err)
	}
	// logd's own refusals of a read, with their words, not an internal error: its one disk
	// search at a time is taken, which is tried again later (429); an action filter that names no
	// action, which is the caller's argument; and an answer longer than the core reads, which a
	// smaller limit fixes.
	var re *logd.ReplyError
	if errors.As(err, &re) {
		switch {
		case strings.HasPrefix(re.Reason, "busy: "):
			return recon.Busy("E-LOG-12", "%s", strings.TrimPrefix(re.Reason, "busy: "))
		case strings.HasPrefix(re.Reason, "no action "):
			return recon.BadArg("action", "E-LOG-13", "%s: name an action that exists", re.Reason)
		}
	}
	if errors.Is(err, logd.ErrReplyTooBig) {
		return fmt.Errorf("%w: the log entries asked for are more than one answer holds; ask for fewer with limit, or narrow the read: %v", recon.ErrViewTooBig, err)
	}
	return err
}

// follower is what a client that can follow the log has: *logd.Client does.
type follower interface {
	Follow(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error
}

// CanFollow implements recon.LogFollower: the read client follows when it can.
func (s *Subsystem) CanFollow() bool {
	_, ok := s.reader().(follower)
	return ok
}

// FollowLog implements recon.LogFollower: logd's follow, on a connection of its own, for the live tails the status
// push shares between pages (A-4736). A follow is not a read of logd's files once a second: logd sends each new line
// that matches as it is written.
func (s *Subsystem) FollowLog(ctx context.Context, f logd.Filter, each func(logd.Entry), lost func(uint64)) error {
	fl, ok := s.reader().(follower)
	if !ok {
		return errors.New("this log client can't follow")
	}
	return fl.Follow(ctx, f, each, lost)
}

// RecentFirewall is the firewall's recent-log, from logd.
func (s *Subsystem) RecentFirewall(ctx context.Context, since uint64, limit int) ([]map[string]any, error) {
	es, err := s.reader().Read(ctx, logd.Filter{Topics: []string{"firewall"}, After: since, Limit: limit})
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, len(es))
	for _, e := range es {
		r := Row(e)
		r["sequence"] = e.ID
		out = append(out, r)
	}
	return out, nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return []string{system.LoggingActionPath} }

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, _, name string, row *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	if row == nil {
		return nil, recon.BadArg("selector", "E-LOG-7", "%s is done on one action", name)
	}
	action := row.Get("name").Str()
	switch name {
	case "test", "clear":
		if err := s.o.Client.Act(ctx, action, name); err != nil {
			return nil, logdDown(err)
		}
		return map[string]any{"done": true}, nil
	case "show":
		f := logd.Filter{Actions: []string{action}, Limit: 100}
		if v, ok := args["limit"]; ok {
			n, err := strconv.Atoi(fmt.Sprint(v))
			if err != nil {
				return nil, recon.BadArg("limit", "E-LOG-8", "limit must be a whole number")
			}
			f.Limit = n
		}
		if v, ok := args["text"].(string); ok {
			f.Text = v
		}
		if env := recon.ActionEnvFrom(ctx); env != nil {
			ctx = logd.WithUser(ctx, env.User) // this user's share of the log-read pool (A-3770)
		}
		es, err := s.reader().Read(ctx, f)
		if err != nil {
			return nil, logdDown(err)
		}
		lines := make([]map[string]any, 0, len(es))
		withheld := 0
		env := recon.ActionEnvFrom(ctx)
		for _, e := range es {
			// A container's output is read with backup-secrets only (A-3937), here as in /log.
			if e.Topic == "container" && (env == nil || env.Can == nil || !env.Can("backup-secrets")) {
				withheld++
				continue
			}
			lines = append(lines, Row(e))
		}
		out := map[string]any{"lines": lines}
		if withheld > 0 {
			out["withheld"] = withheld
		}
		return out, nil
	}
	return nil, recon.ErrNoAction
}

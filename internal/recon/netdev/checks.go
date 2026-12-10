package netdev

import (
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/ipfam"
	"flintwall.org/flintwall/internal/schema/routing"
)

// CheckSpec is one probe, as the worker runs it.
type CheckSpec struct {
	// Target is the one address a probe goes to: the first of Targets in a check's spec, and each of them
	// in turn in the spec a probe is given (forTarget).
	ID, Name, Type, Target string
	// Targets is every target, in order, joined by commas, so a spec stays comparable (A-5170). Empty is
	// Target alone, as a spec made before there were several, or a gateway's own check, has it.
	Targets string
	// DownWhen and UpWhen are the quorum as written: a number, majority, all, or auto for UpWhen.
	DownWhen, UpWhen string
	Port             int
	SourceAddr       string
	SourceIface      string
	Gateway          string
	// Mark is what steers this probe to its private table. 0 means it uses main like anything else.
	Mark              uint32
	TableName         string
	Interval, Timeout time.Duration
	Fail, Recover     int
	Window            int
	Initial           string
	DNSName, DNSType  string
	HTTPPath          string
	HTTPHost          string
	HTTPTLS           bool
	HTTPVerify        bool
	HTTPStatus        string
	Event             bool
	// Stopped is a disabled row: no probes, and what depends on it stays as it was.
	Stopped bool
	// What A-118 added. FwMark is the row's own socket mark. LossThreshold is a percent, with HasLoss,
	// and a zero duration threshold is unset.
	FwMark                            uint32
	DSCP, TTL                         int
	PacketCount, PacketSize           int
	PacketInterval                    time.Duration
	HoldDown, StartupDelay            time.Duration
	LossThreshold                     int
	HasLoss                           bool
	LatencyThreshold, JitterThreshold time.Duration
	TCPSend, TCPExpect, DNSExpect     string
}

// proves is the part of a spec that decides what a probe proves: its path, and what it sends and
// expects back. Two specs that prove the same thing differ only in timing, thresholds, how the
// state is shown and whether it runs, so what a check knows carries over between them, and over
// nothing else. A field added to CheckSpec counts as part of what's proved until it's
// cleared here.
func (s CheckSpec) proves() CheckSpec {
	s.Name, s.TableName, s.Event, s.Stopped, s.Initial = "", "", false, false, ""
	s.Interval, s.Timeout, s.Fail, s.Recover, s.Window = 0, 0, 0, 0, 0
	s.PacketCount, s.PacketInterval, s.HoldDown, s.StartupDelay = 0, 0, 0, 0
	s.LossThreshold, s.HasLoss, s.LatencyThreshold, s.JitterThreshold = 0, false, 0, 0
	// The quorum is a threshold too: what's known carries over a change of it (A-5173).
	s.DownWhen, s.UpWhen = "", ""
	return s
}

// targetList is every target, in order.
func (s CheckSpec) targetList() []string {
	if s.Targets != "" {
		return strings.Split(s.Targets, ",")
	}
	if s.Target != "" {
		return []string{s.Target}
	}
	return nil
}

// forTarget is the spec one probe of one target is made with.
func (s CheckSpec) forTarget(t string) CheckSpec {
	s.Target = t
	return s
}

// quorum is how many failing targets take the check down, and how many passing bring it back (A-5170).
func (s CheckSpec) quorum() (down, up int) {
	return routing.CheckQuorum(s.DownWhen, s.UpWhen, max(len(s.targetList()), 1))
}

// ProbeResult is what one probe found.
type ProbeResult struct {
	OK         bool
	Latency    time.Duration
	Err        string
	HTTPStatus int
	At         time.Time
}

// targetRun is one target's own state machine and statistics: what a check with one target was, before
// there could be several (A-5170).
type targetRun struct {
	addr     string
	state    string // unknown, up or down
	last     ProbeResult
	fails    int
	oks      int
	sent     uint64
	received uint64
	done     uint64
	failed   uint64
	samples  []ProbeResult // the window
	lastHTTP int
	// why says what the window's thresholds found, if anything.
	why string
}

// checkRun is one check: its verdict, from its targets' states by the quorum, and each target's run.
type checkRun struct {
	spec      CheckSpec
	state     string // unknown, up or down
	since     time.Time
	last      ProbeResult // the latest probe of any target
	targets   []*targetRun
	cancel    context.CancelFunc
	stoppedAt string // the state it stopped in, which dependents keep
	// created is when this run began, for startup-delay, and downAt when it last went down, for
	// hold-down.
	created, downAt time.Time
	// seeded is set on a run made from the state file at start, before configure has given it
	// a spec: what its recorded state was about. confirmed is when a probe last gave the state.
	seeded    string
	confirmed time.Time
}

// windowStats are the loss, average, and jitter of a run's window, as status shows them.
func windowStats(samples []ProbeResult) (loss int, n int, sum, lo, hi, jitter time.Duration) {
	var prev time.Duration
	lost := 0
	for _, s := range samples {
		if !s.OK {
			lost++
			continue
		}
		if n == 0 || s.Latency < lo {
			lo = s.Latency
		}
		if s.Latency > hi {
			hi = s.Latency
		}
		if n > 0 {
			d := s.Latency - prev
			if d < 0 {
				d = -d
			}
			jitter += d
		}
		prev = s.Latency
		sum += s.Latency
		n++
	}
	if len(samples) > 0 {
		loss = lost * 100 / len(samples)
	}
	if n > 1 {
		jitter /= time.Duration(n - 1)
	} else {
		jitter = 0
	}
	return loss, n, sum, lo, hi, jitter
}

// degraded says why the window breaks a threshold, or nothing if it doesn't.
func (t *targetRun) degraded(spec CheckSpec) string {
	loss, _, _, _, _, jitter := windowStats(t.samples)
	switch {
	case spec.HasLoss && loss > spec.LossThreshold:
		return fmt.Sprintf("loss: %d%% over the window, above %d%%", loss, spec.LossThreshold)
	case spec.JitterThreshold > 0 && jitter > spec.JitterThreshold:
		return fmt.Sprintf("jitter: %s over the window, above %s", jitter, spec.JitterThreshold)
	}
	return ""
}

// observe runs the target's own state machine on one result: fail-threshold failures in a row, or a
// window that breaks a threshold, take it down; recover-threshold successes bring it up.
func (t *targetRun) observe(spec CheckSpec, res ProbeResult) {
	t.last = res
	t.sent++
	t.done++
	if res.HTTPStatus != 0 {
		t.lastHTTP = res.HTTPStatus
	}
	t.samples = append(t.samples, res)
	if w := max(spec.Window, 1); len(t.samples) > w {
		t.samples = t.samples[len(t.samples)-w:]
	}
	// A reply slower than latency-threshold counts as a failure, though it isn't loss.
	pass := res.OK
	if res.OK {
		t.received++
		if spec.LatencyThreshold > 0 && res.Latency > spec.LatencyThreshold {
			pass = false
			t.last.Err = fmt.Sprintf("slow: %s, above %s", res.Latency.Round(time.Microsecond), spec.LatencyThreshold)
		}
	}
	if pass {
		t.oks++
		t.fails = 0
	} else {
		t.failed++
		t.fails++
		t.oks = 0
	}
	t.why = t.degraded(spec)
	if t.why != "" && t.last.Err == "" {
		t.last.Err = t.why
	}
	switch {
	case t.fails >= spec.Fail || t.why != "":
		t.state = "down"
	case t.oks >= spec.Recover:
		t.state = "up"
	}
}

// ensureTargets gives the run a target run for each of its spec's targets, fresh, if it hasn't got them.
func (r *checkRun) ensureTargets() {
	if r.seeded != "" {
		return // a seed's targets wait for the spec that proves the same
	}
	want := r.spec.targetList()
	if len(want) == 0 {
		want = []string{""}
	}
	if len(r.targets) == len(want) {
		same := true
		for i, t := range r.targets {
			if t.addr == "" {
				t.addr = want[i] // a seed from a file that kept the check's run alone
			}
			same = same && t.addr == want[i]
		}
		if same {
			return
		}
	}
	r.targets = make([]*targetRun, len(want))
	for i, a := range want {
		r.targets[i] = &targetRun{addr: a, state: "unknown"}
	}
}

// adoptTargets makes the runs match the spec's targets after an edit of them: a target that was there
// keeps its run, a new one starts unknown. The check's own state stays, and the next probe's result
// is judged against the targets as they now are.
func (r *checkRun) adoptTargets() {
	want := r.spec.targetList()
	if len(want) == 0 {
		return
	}
	old := r.targets
	r.targets = make([]*targetRun, len(want))
	for i, a := range want {
		r.targets[i] = &targetRun{addr: a, state: "unknown"}
		for _, t := range old {
			if t.addr == a || (t.addr == "" && len(old) == 1 && len(want) == 1) {
				t.addr = a
				r.targets[i] = t
				break
			}
		}
	}
}

// t is target i's run.
func (r *checkRun) t(i int) *targetRun {
	r.ensureTargets()
	return r.targets[i]
}

// counts is how many targets are failing and passing now. A target not heard from yet is neither.
func (r *checkRun) counts() (failing, passing int) {
	for _, t := range r.targets {
		switch t.state {
		case "down":
			failing++
		case "up":
			passing++
		}
	}
	return failing, passing
}

// effective is what a route sees: unknown counts as the state a check is told to start in.
func (r *checkRun) effective() string {
	if r.state == "unknown" {
		return r.spec.Initial
	}
	return r.state
}

// observe runs the state machine on one result of the first target, as for a check of one target.
func (r *checkRun) observe(res ProbeResult) (changed bool) { return r.observeTarget(0, res) }

// observeTarget runs target i's state machine on one result, then the check's: down once down-when
// targets are failing, up once up-when are passing, and otherwise as it was (A-5170). It says whether
// the effective state moved.
func (r *checkRun) observeTarget(i int, res ProbeResult) (changed bool) {
	r.ensureTargets()
	if i < 0 || i >= len(r.targets) {
		return false
	}
	t := r.targets[i]
	t.observe(r.spec, res)
	r.last = t.last
	r.confirmed = res.At
	before := r.effective()
	if r.created.IsZero() {
		r.created = res.At
	}
	failing, passing := r.counts()
	down, up := r.spec.quorum()
	// startup-delay holds the state where it started, while the samples still count.
	held := r.spec.StartupDelay > 0 && res.At.Sub(r.created) < r.spec.StartupDelay
	switch {
	case held:
	case failing >= down:
		if r.state != "down" {
			r.downAt = res.At
		}
		r.state = "down"
	case passing >= up:
		// hold-down keeps it down for at least this long once it's gone down.
		if r.state != "down" || r.spec.HoldDown == 0 || res.At.Sub(r.downAt) >= r.spec.HoldDown {
			r.state = "up"
		}
	}
	if r.effective() != before || r.since.IsZero() {
		r.since = res.At
		return r.effective() != before
	}
	return false
}

// quorumLine says how the targets stand against the quorum, such as "2 of 3 targets failing (down at 2
// failing, up at 2 passing)". Empty with one target.
func (r *checkRun) quorumLine() string {
	n := len(r.spec.targetList())
	if n < 2 {
		return ""
	}
	failing, passing := r.counts()
	down, up := r.spec.quorum()
	line := fmt.Sprintf("%d of %d targets failing", failing, n)
	if passing != n-failing {
		line += fmt.Sprintf(", %d passing", passing)
	}
	return line + fmt.Sprintf(" (down at %d failing, up at %d passing)", down, up)
}

// why is what a state change or a down check says: with one target its last error, with several the
// quorum and each failing target's error.
func (r *checkRun) why() string {
	if len(r.targets) < 2 {
		if len(r.targets) == 1 {
			return r.targets[0].last.Err
		}
		return ""
	}
	out := r.quorumLine()
	var parts []string
	for _, t := range r.targets {
		if t.state == "down" {
			parts = append(parts, t.addr+" "+orWord(t.last.Err, "failing"))
		}
	}
	if len(parts) > 0 {
		out += ": " + strings.Join(parts, ", ")
	}
	return out
}

// ChecksDesired is what the config wants probed.
type ChecksDesired struct{ Specs map[string]CheckSpec }

// checkManager runs the workers. It lives as long as the daemon, as the probes' state does: a
// commit that changes nothing about a check doesn't disturb its count.
type checkManager struct {
	mu     sync.Mutex
	runs   map[string]*checkRun
	ctx    context.Context
	now    func() time.Time
	notify func(what, event, detail string)
	probe  func(ctx context.Context, s CheckSpec) ProbeResult
	// file is where what each check knows is kept across a restart of the core, on a tmpfs, so not
	// across a reboot. Empty keeps nothing. saving is set while a write is waiting.
	file    string
	saving  *time.Timer
	writeMu sync.Mutex
}

func newCheckManager(now func() time.Time) *checkManager {
	return &checkManager{runs: map[string]*checkRun{}, now: now, probe: runProbe}
}

// start lets workers run. Before it, checks are configured but not probed, which is true of boot:
// the watcher starts once the box is at the right revision.
func (m *checkManager) start(ctx context.Context, notify func(what, event, detail string)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ctx = ctx
	m.notify = notify
	for _, r := range m.runs {
		m.launch(r)
	}
}

func (m *checkManager) launch(r *checkRun) {
	if m.ctx == nil || r.spec.Stopped || r.cancel != nil || r.seeded != "" {
		return
	}
	ctx, cancel := context.WithCancel(m.ctx)
	r.cancel = cancel
	r.ensureTargets()
	// Each target on its own worker, side by side, so a round of several takes no longer than one.
	for i := range r.targets {
		go m.loop(ctx, r, i)
	}
}

func (m *checkManager) loop(ctx context.Context, r *checkRun, i int) {
	for {
		m.mu.Lock()
		spec := r.spec
		targets := spec.targetList()
		m.mu.Unlock()
		if i >= len(targets) {
			return
		}
		probe := spec.forTarget(targets[i])
		// packet-count probes make one round, packet-interval apart, each a sample of its own.
		for k := 0; k < max(spec.PacketCount, 1); k++ {
			if k > 0 {
				select {
				case <-ctx.Done():
					return
				case <-time.After(spec.PacketInterval):
				}
			}
			res := m.probe(ctx, probe)
			if ctx.Err() != nil {
				return
			}
			res.At = m.now()
			m.mu.Lock()
			if ctx.Err() != nil {
				m.mu.Unlock() // stopped while this was in flight: the targets may have moved on (N1)
				return
			}
			changed := r.observeTarget(i, res)
			m.changedLocked()
			state := r.effective()
			why := r.why()
			notify := m.notify
			m.mu.Unlock()
			if changed && notify != nil {
				detail := fmt.Sprintf("%s%s is %s", recon.CheckCausePrefix, spec.Name, state)
				if why != "" {
					detail += ": " + why
				}
				event := ""
				if spec.Event {
					event = "routing.check.state"
				}
				notify(detail, event, detail)
			}
		}
		// Jittered by 10%, so checks don't move in step.
		wait := time.Duration(float64(spec.Interval) * (0.9 + 0.2*rand.Float64()))
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// configure makes the set of checks match, with none of what changed running yet: the rule and
// private route its probes go by are made later in the same pass, and a probe sent before that
// would go by main, and could count towards an unproven path being up. launchAll starts them.
// A check whose path, or what it sends and expects, changed starts again from what it's told to start from, as what it
// knew was about a different path.
func (m *checkManager) configure(want map[string]CheckSpec) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, r := range m.runs {
		spec, ok := want[id]
		if ok && spec == r.spec {
			continue
		}
		if r.cancel != nil {
			r.cancel()
			r.cancel = nil
		}
		if !ok {
			delete(m.runs, id)
			continue
		}
		if r.seeded != "" && keysCarry(r.seeded, spec.provesKey()) {
			// What the state file had from before a restart, about what this proves.
			r.spec, r.seeded = spec, ""
			r.adoptTargets()
			continue
		}
		if r.seeded == "" && keysCarry(r.spec.provesKey(), spec.provesKey()) {
			// Thresholds and timing move, and what's known stays. Stopping keeps the state too. So does
			// a change of targets that leaves one of them: each target left keeps its own run, and a new
			// one starts unknown (N1).
			r.spec = spec
			r.adoptTargets()
			continue
		}
		m.runs[id] = &checkRun{spec: spec, state: "unknown"}
	}
	for id, spec := range want {
		if _, ok := m.runs[id]; !ok {
			m.runs[id] = &checkRun{spec: spec, state: "unknown"}
		}
	}
	m.changedLocked()
}

// launchAll starts whatever should be running and isn't.
func (m *checkManager) launchAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range m.runs {
		m.launch(r)
	}
}

// running is what has a worker now. With no watcher yet there's nothing to start one with, and
// that isn't a difference to plan for: everything starts when the watcher does.
func (m *checkManager) running(want map[string]CheckSpec) map[string]CheckSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.ctx == nil {
		return want
	}
	out := map[string]CheckSpec{}
	for id, r := range m.runs {
		if r.cancel != nil {
			out[id] = r.spec
		}
	}
	return out
}

// states is what routes see.
func (m *checkManager) states() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.runs))
	for id, r := range m.runs {
		out[id] = r.effective()
	}
	return out
}

// proving is what each run's state is about, by provesKey: its spec's, or a seed's not yet
// configured. A state is only worth anything to something that wants the same proved.
func (m *checkManager) proving() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]string, len(m.runs))
	for id, r := range m.runs {
		if r.seeded != "" {
			out[id] = r.seeded
		} else {
			out[id] = r.spec.provesKey()
		}
	}
	return out
}

// verdicts is each wanted check's state as what depends on it should take it now: what the run
// knows, when it's about what the check now proves, and initial-state otherwise, as for a check
// added in this commit, one whose target just changed, or one not configured yet after a restart
// Routes take the same from project.
func (m *checkManager) verdicts(want map[string]CheckSpec) map[string]string {
	states, proving := m.states(), m.proving()
	out := make(map[string]string, len(want))
	for id, spec := range want {
		out[id] = spec.Initial
		if st, ok := states[id]; ok && st != "" && st != "unknown" && keysCarry(proving[id], spec.provesKey()) {
			out[id] = st
		}
	}
	return out
}

// specs is what each configured run probes. A seed not yet configured isn't one.
func (m *checkManager) specs() map[string]CheckSpec {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]CheckSpec, len(m.runs))
	for id, r := range m.runs {
		if r.seeded == "" {
			out[id] = r.spec
		}
	}
	return out
}

// statusOf gives one check's status, every field it can know: the check's own, totals and windows over
// its targets, and a row for each target (A-5172).
func (m *checkManager) statusOf(id string) map[string]any {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]any{"state": "unknown", "last-change": "", "last-probe": "", "last-error": "", "latency": "", "latency-avg": "", "latency-min": "", "latency-max": "", "jitter": "",
		"loss": 0, "sent": 0, "received": 0, "probes-done": 0, "probes-failed": 0, "last-http-status": 0, "consecutive-failures": 0, "consecutive-successes": 0, "probe-path": "",
		"quorum": "", "targets": []map[string]any{}}
	r, ok := m.runs[id]
	if !ok {
		return out
	}
	if r.seeded == "" {
		r.ensureTargets()
	}
	out["state"] = r.state
	out["probe-path"] = r.spec.path()
	out["quorum"] = r.quorumLine()
	if !r.since.IsZero() {
		out["last-change"] = r.since.UTC().Format(time.RFC3339)
	}
	var sent, received, done, failed uint64
	var all []ProbeResult
	lastHTTP := 0
	rows := []map[string]any{}
	for _, t := range r.targets {
		sent, received, done, failed = sent+t.sent, received+t.received, done+t.done, failed+t.failed
		all = append(all, t.samples...)
		if t.lastHTTP != 0 {
			lastHTTP = t.lastHTTP
		}
		row := map[string]any{"target": t.addr, "state": t.state, "consecutive-failures": t.fails, "consecutive-successes": t.oks, "sent": t.sent, "received": t.received}
		if !t.last.At.IsZero() {
			row["last-probe"] = t.last.At.UTC().Format(time.RFC3339) + " " + okWord(t.last.OK)
			if t.last.Err != "" {
				row["last-error"] = t.last.Err
			}
			if t.last.OK {
				row["latency"] = latencyText(t.last.Latency)
			}
		}
		if len(t.samples) > 0 {
			loss, n, sum, _, _, jitter := windowStats(t.samples)
			row["loss"] = loss
			if n > 0 {
				row["latency-avg"] = latencyText(sum / time.Duration(n))
			}
			if n > 1 {
				row["jitter"] = latencyText(jitter)
			}
		}
		rows = append(rows, row)
	}
	out["targets"] = rows
	out["sent"], out["received"] = sent, received
	out["probes-done"], out["probes-failed"] = done, failed
	out["last-http-status"] = lastHTTP
	if len(r.targets) == 1 {
		out["consecutive-failures"], out["consecutive-successes"] = r.targets[0].fails, r.targets[0].oks
	}
	if !r.last.At.IsZero() {
		out["last-probe"] = r.last.At.UTC().Format(time.RFC3339) + " " + okWord(r.last.OK)
		if r.last.OK {
			out["latency"] = latencyText(r.last.Latency)
		}
		out["last-error"] = r.last.Err
		if len(r.targets) > 1 && r.state == "down" {
			out["last-error"] = r.why()
		}
	}
	if len(all) > 0 {
		loss, n, sum, lo, hi, jitter := windowStats(all)
		out["loss"] = loss
		if n > 0 {
			out["latency-avg"], out["latency-min"], out["latency-max"] = latencyText(sum / time.Duration(n)), latencyText(lo), latencyText(hi)
			// Jitter is between one host's replies: with several targets, each target's is in its row.
			if n > 1 && len(r.targets) == 1 {
				out["jitter"] = latencyText(jitter)
			}
		}
	}
	return out
}

// latencyText is a reply time as the status shows it: milliseconds to a tenth (a whole number with no decimal), or to the whole for 100 or more,
// not the nanoseconds a time.Duration prints (N9).
func latencyText(d time.Duration) string {
	ms := float64(d) / float64(time.Millisecond)
	if ms >= 100 {
		return strconv.FormatFloat(ms, 'f', 0, 64) + "ms"
	}
	return strings.TrimSuffix(strconv.FormatFloat(ms, 'f', 1, 64), ".0") + "ms"
}

func okWord(ok bool) string {
	if ok {
		return "ok"
	}
	return "failed"
}

// detail is what a route that names this check shows of it: the quorum with several targets, the last
// error of a down check with one (A-5172).
func (m *checkManager) detail(id string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[id]
	if !ok {
		return ""
	}
	if len(r.spec.targetList()) > 1 {
		return r.why()
	}
	if r.effective() == "down" {
		return r.why()
	}
	return ""
}

func (s CheckSpec) path() string {
	out := "source " + orWord(s.SourceAddr, "auto") + ", interface " + orWord(s.SourceIface, "any")
	switch s.Gateway {
	case "":
	case routing.CheckCurrentRouter:
		out += ", gateway waiting for a router advertisement on " + orWord(s.SourceIface, "its interface")
	case "dhcp":
		// gateway=dhcp with no lease yet to give the router: the private table has no way out (A-1749).
		out += ", gateway waiting for a DHCP lease on " + orWord(s.SourceIface, "its interface")
	default:
		out += ", gateway " + s.Gateway
	}
	if s.TableName != "" {
		out += ", table " + s.TableName
	}
	return out
}

func orWord(s, word string) string {
	if s == "" {
		return word
	}
	return s
}

// Checks reconciles /routing/check: the worker, and nothing in the kernel. What a check needs of
// the kernel is a route and a rule, and those subsystems own those.
type Checks struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *Checks) Name() string { return "checks" }

// DependsOn implements recon.Subsystem.
func (s *Checks) DependsOn() []string { return []string{"neighbors"} }

// Desired implements recon.Subsystem. It's pure.
func (s *Checks) Desired(e *schema.Effective) (recon.State, error) {
	d := ChecksDesired{Specs: map[string]CheckSpec{}}
	for _, c := range e.Rows(routing.Check.Path) {
		targets := routing.CheckTargets(c.Get("target"))
		spec := CheckSpec{ID: c.ID, Name: c.Get("name").Str(), Type: c.Get("type").Str(), SourceIface: c.Get("source-interface").Str(),
			Gateway: c.Get("gateway").Str(), Interval: durationOf(c.Get("interval")), Timeout: durationOf(c.Get("timeout")), Fail: int(c.Get("fail-threshold").Int()), Recover: int(c.Get("recover-threshold").Int()),
			Window: int(c.Get("window").Int()), Initial: c.Get("initial-state").Str(), DNSName: c.Get("dns-name").Str(), DNSType: c.Get("dns-type").Str(), HTTPPath: c.Get("http-url-path").Str(),
			HTTPHost: c.Get("http-host").Str(), HTTPTLS: c.Get("http-tls").Bool(), HTTPVerify: c.Get("http-tls-verify").Bool(), HTTPStatus: c.Get("http-expect-status").Str(), Event: c.Get("event").Bool(), Stopped: !c.Enabled()}
		if len(targets) > 0 {
			spec.Target = targets[0]
		}
		if len(targets) > 1 {
			spec.Targets = strings.Join(targets, ",")
		}
		spec.DownWhen, spec.UpWhen = routing.QuorumWord(c.Get("down-when")), routing.QuorumWord(c.Get("up-when"))
		if v := c.Get("source-address"); !v.IsWord("auto") {
			spec.SourceAddr = v.Str()
		}
		spec.FwMark = uint32(c.Get("fwmark").Int())
		spec.DSCP, spec.TTL = int(c.Get("dscp").Int()), int(c.Get("ttl").Int())
		spec.PacketCount, spec.PacketSize = int(c.Get("packet-count").Int()), int(c.Get("packet-size").Int())
		spec.PacketInterval, spec.HoldDown, spec.StartupDelay = durationOf(c.Get("packet-interval")), durationOf(c.Get("hold-down")), durationOf(c.Get("startup-delay"))
		if v := c.Get("loss-threshold"); !v.IsZero() {
			spec.LossThreshold, spec.HasLoss = int(v.Int()), true
		}
		spec.LatencyThreshold, spec.JitterThreshold = durationOf(c.Get("latency-threshold")), durationOf(c.Get("jitter-threshold"))
		spec.TCPSend, spec.TCPExpect, spec.DNSExpect = c.Get("tcp-send").Str(), c.Get("tcp-expect").Str(), c.Get("dns-expect").Str()
		if v := c.Get("port"); !v.IsZero() {
			spec.Port = int(v.Int())
		} else if spec.Type == "dns" {
			spec.Port = 53
		} else if spec.Type == "http" {
			spec.Port = 80
		}
		ref := c.Get("routing-table").Str()
		if spec.Gateway != "" || ref != "main" {
			if m, ok := e.ID(schema.PoolRoutingMark, c.ID); ok {
				spec.Mark = schema.Pools[schema.PoolRoutingMark].Encode(m)
			}
			spec.TableName = "check-" + spec.Name
			if spec.Gateway == "" {
				spec.TableName = tableNameOf(e, ref)
			}
		}
		d.Specs[c.ID] = spec
	}
	// What check-gateway asks for. A row's own probe of its own gateway, on the design's timing.
	for _, r := range ipfam.EffRoutes(e) {
		if !r.Enabled() || !r.Get("check-gateway").IsWord("icmp") {
			continue
		}
		for _, g := range r.Get("gateway").Items() {
			a, dev := schema.SplitGateway(g.Str())
			if !a.IsValid() {
				continue
			}
			id := implicitCheck(r.ID, g.Str())
			d.Specs[id] = CheckSpec{ID: id, Name: "gateway " + g.Str(), Type: "icmp", Target: a.String(), SourceIface: dev, Interval: 10 * time.Second, Timeout: time.Second,
				Fail: 2, Recover: 1, Window: 20, Initial: "down", Event: true, TTL: 64, PacketCount: 1, PacketSize: 56}
		}
	}
	return d, nil
}

func durationOf(v schema.Value) time.Duration {
	d, err := schema.ParseDuration(v.Str())
	if err != nil {
		return 0
	}
	return time.Duration(d)
}

// Actual implements recon.Subsystem: what the worker is running.
func (s *Checks) Actual(context.Context) (recon.State, error) {
	return ChecksDesired{Specs: s.k.checks.specs()}, nil
}

// Plan implements recon.Subsystem. It's pure.
func (s *Checks) Plan(desired, actual recon.State) []recon.Op {
	d := desired.(ChecksDesired)
	if actual != nil && maps.Equal(d.Specs, actual.(ChecksDesired).Specs) {
		return nil
	}
	names := make([]string, 0, len(d.Specs))
	for _, sp := range d.Specs {
		names = append(names, sp.Name)
	}
	sort.Strings(names)
	return []recon.Op{{Kind: "update", Object: "health checks", Detail: fmt.Sprintf("%d in all", len(names)), Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem.
func (s *Checks) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Checks) Apply(ctx context.Context, ops []recon.Op) error {
	for _, op := range ops {
		if err := ctx.Err(); err != nil {
			return err
		}
		d, ok := op.Data.(ChecksDesired)
		if !ok {
			return fmt.Errorf("%s: not a check op", op.Object)
		}
		s.k.checks.configure(d.Specs)
	}
	return nil
}

// Verify implements recon.Subsystem. Whether a check is up isn't drift: it's what it's for.
func (s *Checks) Verify(_ context.Context, desired recon.State) []recon.Drift {
	if maps.Equal(desired.(ChecksDesired).Specs, s.k.checks.specs()) {
		return nil
	}
	return []recon.Drift{{Object: "health checks", Field: "running", Want: "as configured", Got: "differs", MustHold: true}}
}

// CheckRunner starts the probes, as the last thing in a pass, once the rules and private routes they
// go by are there. Checks has to come before routes, as routes depend on what a check says.
type CheckRunner struct{ k *Kernel }

// Name implements recon.Subsystem.
func (s *CheckRunner) Name() string { return "check-probes" }

// DependsOn implements recon.Subsystem.
func (s *CheckRunner) DependsOn() []string { return []string{"rules"} }

// Desired implements recon.Subsystem. It's pure.
func (s *CheckRunner) Desired(e *schema.Effective) (recon.State, error) {
	d, err := (&Checks{k: s.k}).Desired(e)
	if err != nil {
		return nil, err
	}
	out := ChecksDesired{Specs: map[string]CheckSpec{}}
	for id, sp := range d.(ChecksDesired).Specs {
		if !sp.Stopped {
			out.Specs[id] = sp
		}
	}
	return out, nil
}

// Actual implements recon.Subsystem. It's what's probing, against what's wanted when nothing can yet.
func (s *CheckRunner) Actual(context.Context) (recon.State, error) {
	return ChecksDesired{Specs: nil}, nil
}

// Plan implements recon.Subsystem. It's pure. With no actual, or anything other than what's wanted
// running, it starts what's missing.
func (s *CheckRunner) Plan(desired, _ recon.State) []recon.Op {
	d := desired.(ChecksDesired)
	if maps.Equal(d.Specs, s.k.checks.running(d.Specs)) {
		return nil
	}
	return []recon.Op{{Kind: "update", Object: "health check probes", Detail: "starting", Impact: schema.Live, Data: d}}
}

// Check implements recon.Subsystem.
func (s *CheckRunner) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *CheckRunner) Apply(ctx context.Context, _ []recon.Op) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.k.checks.launchAll()
	return nil
}

// Verify implements recon.Subsystem. Workers are checked by what they report.
func (s *CheckRunner) Verify(context.Context, recon.State) []recon.Drift { return nil }

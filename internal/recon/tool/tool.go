// Package tool runs the diagnostic tools under /tool (A-308, A-512, A-520). Ping, arping, ndisc6 and
// iperf3 are Alpine's programs, run as the audit says; traceroute and its repeating mode are Go,
// sharing the health checks' probe setup. A caller watching (recon.WithStream) gets each line as it's
// made, as from a shell, and stops the run as Ctrl-C would. Every run returns when it ends, with the
// command that ran, the lines it produced and a summary. The bandwidth server opens its port in the
// firewall's tool chain while it runs. Nothing here is configuration, so the subsystem has nothing to
// reconcile: it carries out actions, keeps the last run's result as the tool's status, and sweeps a
// port left open by a run that is no longer going.
package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"flintwall.org/flintwall/internal/clockguard"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/recon/ra"
	"flintwall.org/flintwall/internal/schema"
	tschema "flintwall.org/flintwall/internal/schema/tool"
	"flintwall.org/flintwall/internal/termsafe"
)

// Options say where the programs are.
type Options struct {
	Ping, Arping, Ndisc6, Iperf3 string
	// Nft is the nft program, for the bandwidth server's port.
	Nft string
	// Resolve turns <interface>@<pool> into that interface's address from the pool now.
	Resolve func(e *schema.Effective, spec string) (string, bool)
	Log     *slog.Logger
	// WolSend and Iface replace the sockets and the interface lookup, for the tests.
	WolSend wolSenders
	Iface   func(name string) (ifaceInfo, error)
	// Tcpdump is the program, CaptureDir the capture dataset's mount ("" for none), and CaptureUser the
	// account captures run as. RunAsSelf runs them as the core, for the tests only.
	Tcpdump, CaptureDir, CaptureUser string
	// BandwidthUser is the account iperf3 runs as, with no capabilities. Empty is flintiperf, or the capture user on an image without it (A-2378).
	BandwidthUser string
	RunAsSelf     bool
	// Self is the program the traffic helper is (the core itself), and SelfArgs what follows "traffic".
	Self     string
	SelfArgs []string
	// Free reads the capture dataset's free bytes, and Audit writes an audit entry as the system, for
	// the sweep that deletes expired captures. Both are for the tests to replace or the daemon to set.
	Free  func(dir string) (int64, error)
	Audit func(event, path, detail string) error
	// Guard decides whether the wall clock may delete saved captures by age. Nil is the process's.
	Guard *clockguard.Guard
	// MaxRuns caps the runs going at once, over every tool, so the tools can't be used as a flood source.
	MaxRuns int
	// LookupHost resolves a name to all its addresses, and OwnAddrs lists the addresses on this box's
	// interfaces, for the DNS lookup's check of a URL's host, or why they can't be read. Tests replace
	// them; unset is the system's (netguard.OwnAddrs).
	LookupHost func(ctx context.Context, host string) ([]netip.Addr, error)
	OwnAddrs   func() ([]netip.Addr, error)
	// LookupAddr gives an address's names, for the traceroute's use-dns. Tests replace it; unset is the
	// system's resolver.
	LookupAddr func(ctx context.Context, addr string) ([]string, error)
}

// MaxRun is the longest a run nobody is watching lasts: it returns its results at its end, so it needs
// one. A watched run lasts until it ends, it's stopped, or its caller goes, as from a shell (A-520).
const MaxRun = time.Hour

// Subsystem carries the tools' actions out.
type Subsystem struct {
	o Options

	mu      sync.Mutex
	running map[string]map[int]context.CancelFunc
	// meta says whose each capture or traffic run is (A-1535).
	meta  map[string]map[int]*runMeta
	next  int
	total int
	last  map[string]map[string]any
	slots [toolSlots]bool
	// serverOn is a bandwidth server running. portMu holds the tool chain still while a server opens
	// its port, or the sweep looks for one left open.
	ownerUID atomic.Int64
	// sweptAt is when the expired captures were last looked for.
	sweptAt time.Time
	// saving is the saved captures running now, which the sweep never deletes.
	saving   map[string]bool
	serverOn bool
	portMu   sync.Mutex
}

// New makes the subsystem.
func New(o Options) *Subsystem {
	if o.Ping == "" {
		o.Ping = "ping"
	}
	if o.Arping == "" {
		o.Arping = "arping"
	}
	if o.Ndisc6 == "" {
		o.Ndisc6 = "ndisc6"
	}
	if o.Iperf3 == "" {
		o.Iperf3 = "iperf3"
	}
	if o.Tcpdump == "" {
		o.Tcpdump = "tcpdump"
	}
	if o.Nft == "" {
		o.Nft = "nft"
	}
	if o.MaxRuns <= 0 {
		o.MaxRuns = 8
	}
	if o.Log == nil {
		o.Log = slog.Default()
	}
	return &Subsystem{o: o, running: map[string]map[int]context.CancelFunc{}, meta: map[string]map[int]*runMeta{}, last: map[string]map[string]any{}}
}

// Name implements recon.Subsystem.
func (s *Subsystem) Name() string { return "tools" }

// DependsOn implements recon.Subsystem.
func (s *Subsystem) DependsOn() []string { return nil }

// Desired implements recon.Subsystem: there is nothing to configure.
func (s *Subsystem) Desired(*schema.Effective) (recon.State, error) { return struct{}{}, nil }

// Actual implements recon.Subsystem.
func (s *Subsystem) Actual(context.Context) (recon.State, error) { return struct{}{}, nil }

// Plan implements recon.Subsystem.
func (s *Subsystem) Plan(recon.State, recon.State) []recon.Op { return nil }

// Check implements recon.Subsystem.
func (s *Subsystem) Check(context.Context, []recon.Op) error { return nil }

// Apply implements recon.Subsystem.
func (s *Subsystem) Apply(context.Context, []recon.Op) error { return nil }

// Verify implements recon.Subsystem: there is nothing to drift, but a port left open in the tool
// chain with no server running, as a crash of the core leaves, is closed here.
func (s *Subsystem) Verify(ctx context.Context, _ recon.State) []recon.Drift {
	s.sweep(ctx)
	s.sweepRules()
	s.mu.Lock()
	due := time.Since(s.sweptAt) >= time.Hour
	if due {
		s.sweptAt = time.Now()
	}
	s.mu.Unlock()
	if due {
		s.sweepCaptures(time.Now())
	}
	return nil
}

// ActionPaths implements recon.ActionSource.
func (s *Subsystem) ActionPaths() []string { return tschema.AllPaths() }

// StatusPaths implements recon.StatusSource.
func (s *Subsystem) StatusPaths() []string { return s.ActionPaths() }

// Status implements recon.StatusSource: what the last run of this tool found, and how many are going.
func (s *Subsystem) Status(_ context.Context, row schema.EffRow) (map[string]any, error) {
	return s.statusOf(row.Path()), nil
}

func (s *Subsystem) statusOf(path string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]any{}
	for k, v := range s.last[path] {
		out[k] = v
	}
	out["running"] = len(s.running[path])
	if isCapturePath(path) {
		// Who is running what, and nothing of what they see.
		var runs []string
		for _, m := range s.meta[path] {
			b := int64(0)
			if m.Bytes != nil {
				b = m.Bytes()
			}
			runs = append(runs, fmt.Sprintf("%s on %s since %s, %d bytes", termsafe.Clean(m.User), termsafe.Clean(m.Iface), m.Started.UTC().Format(time.RFC3339), b))
		}
		slices.Sort(runs)
		out["runs"] = runs
	}
	return out
}

// Action implements recon.ActionSource.
func (s *Subsystem) Action(ctx context.Context, path, name string, _ *schema.EffRow, _ string, args map[string]any) (map[string]any, error) {
	switch name {
	case "stop":
		n, owners := s.stopRuns(path, callerName(ctx))
		out := map[string]any{"stopped": n}
		if len(owners) > 0 {
			out["of"] = owners
		}
		return out, nil
	case "run":
	case "list", "download", "delete":
		if path != tschema.CapturePath {
			return nil, recon.ErrNoAction
		}
		return s.captureAction(ctx, name, args)
	default:
		return nil, recon.ErrNoAction
	}
	var e *schema.Effective
	if env := recon.ActionEnvFrom(ctx); env != nil && env.Running != nil {
		e = env.Running()
	}
	ctx, end, meta, err := s.beginRun(ctx, path)
	if err != nil {
		return nil, err
	}
	defer end()
	var out map[string]any
	switch path {
	case tschema.PingPath:
		out, err = s.ping(ctx, e, args)
	case tschema.TraceroutePath:
		out, err = s.traceroute(ctx, e, args)
	case tschema.BandwidthPath:
		out, err = s.bandwidth(ctx, e, args)
	case tschema.ServerPath:
		out, err = s.bandwidthServer(ctx, e, args)
	case tschema.WolPath:
		out, err = s.wol(ctx, e, args)
	case tschema.LookupPath:
		out, err = s.lookup(ctx, e, args)
	case tschema.CapturePath:
		out, err = s.capture(ctx, e, args, meta)
	case tschema.TrafficPath:
		out, err = s.traffic(ctx, args, meta)
	default:
		return nil, recon.ErrNoAction
	}
	if err != nil {
		return nil, err
	}
	out["stopped"] = stopped(ctx)
	s.remember(path, out)
	return out, nil
}

// errStopped is how stop, or Ctrl-C from the caller watching, ends a run.
var errStopped = recon.ErrStopped

// stopped reports a run ended by stop or Ctrl-C, rather than by its caller going or its time.
func stopped(ctx context.Context) bool {
	return ctx.Err() != nil && errors.Is(context.Cause(ctx), errStopped)
}

// runMeta is whose a run is, for the caps and for naming both users when one stops the other's.
type runMeta struct {
	User, Iface string
	Started     time.Time
	// Stopper is who asked it to stop, when that is not the user who started it.
	Stopper string
	// Bytes reads how much the run has written, for the status.
	Bytes func() int64
}

// The caps of the runs that see traffic: one a user and two in all, for each of the capture and the
// traffic, inside the cap of every tool (A-1572). The code is the one the catalogue gives.
const (
	capturePerUser = 1
	captureTotal   = 2
)

func captureCode(path string) string {
	if path == tschema.TrafficPath {
		return "E-TRAFFIC-3"
	}
	return "E-CAPTURE-6"
}

func isCapturePath(path string) bool { return slices.Contains(tschema.CapturePaths, path) }

// callerName is who is asking, for a run's owner.
func callerName(ctx context.Context) string {
	if env := recon.ActionEnvFrom(ctx); env != nil && env.User != "" {
		return env.User
	}
	return "system"
}

// begin counts a run in, and gives it a context that stop can end.
func (s *Subsystem) begin(ctx context.Context, path string) (context.Context, func(), error) {
	ctx, end, _, err := s.beginRun(ctx, path)
	return ctx, end, err
}

// beginRun is begin that also says whose the run is.
func (s *Subsystem) beginRun(ctx context.Context, path string) (context.Context, func(), *runMeta, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.total >= s.o.MaxRuns {
		return nil, nil, nil, recon.Refused("E-TOOL-7", "%d tool runs are going already, which is as many as are allowed: wait for one, or stop it", s.total)
	}
	m := &runMeta{User: callerName(ctx), Started: time.Now()}
	if isCapturePath(path) {
		mine := 0
		for _, o := range s.meta[path] {
			if o.User == m.User {
				mine++
			}
		}
		switch {
		case mine >= capturePerUser:
			return nil, nil, nil, recon.Refused(captureCode(path), "%s: %s already has a run of this tool going, which is as many as one user may have: stop it first", captureCode(path), m.User)
		case len(s.meta[path]) >= captureTotal:
			return nil, nil, nil, recon.Refused(captureCode(path), "%s: %d runs of this tool are going already, which is as many as are allowed: wait for one, or stop it", captureCode(path), len(s.meta[path]))
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	cancelT := context.CancelFunc(func() {})
	if !recon.Streaming(ctx) && path != tschema.ServerPath { // the server has its own max-run
		ctx, cancelT = context.WithTimeoutCause(ctx, MaxRun, errors.New("this run reached the longest a run can last"))
	}
	s.next++
	id := s.next
	if s.running[path] == nil {
		s.running[path] = map[int]context.CancelFunc{}
	}
	s.running[path][id] = func() { cancel(errStopped) }
	if s.meta[path] == nil {
		s.meta[path] = map[int]*runMeta{}
	}
	s.meta[path][id] = m
	s.total++
	return ctx, func() {
		cancelT()
		cancel(nil)
		s.mu.Lock()
		delete(s.running[path], id)
		delete(s.meta[path], id)
		s.total--
		s.mu.Unlock()
	}, m, nil
}

func (s *Subsystem) stopAll(path string) int { n, _ := s.stopRuns(path, ""); return n }

// stopRuns stops the runs of a tool, and says whose they were. A run stopped by another user than its
// own remembers who, so its end names both (A-1535).
func (s *Subsystem) stopRuns(path, by string) (int, []string) {
	s.mu.Lock()
	var fs []context.CancelFunc
	var owners []string
	for id, f := range s.running[path] {
		fs = append(fs, f)
		if m := s.meta[path][id]; m != nil {
			owners = append(owners, m.User)
			if by != "" && m.User != by {
				m.Stopper = by
			}
		}
	}
	s.mu.Unlock()
	for _, f := range fs {
		f()
	}
	slices.Sort(owners)
	return len(fs), owners
}

// remember keeps the run's result as the status: its summary, and its last line's fields.
func (s *Subsystem) remember(path string, out map[string]any) {
	st := map[string]any{}
	// What a capture or a traffic run shows is the caller's: its last line is not kept as the status (A-1535).
	if lines, ok := out["lines"].([]map[string]any); ok && len(lines) > 0 && !isCapturePath(path) {
		for k, v := range lines[len(lines)-1] {
			st[k] = v
		}
	}
	for k, v := range out {
		if k != "lines" && k != "intervals" && k != "table" {
			st[k] = v
		}
	}
	s.mu.Lock()
	s.last[path] = st
	s.mu.Unlock()
}

// endless checks a count. 0 runs until stopped, as a shell's ping does, which only a caller watching
// can do. A run nobody watches has to end within MaxRun, and need is how long the count takes.
func endless(ctx context.Context, count int, need time.Duration) error {
	watched := recon.Streaming(ctx)
	switch {
	case count < 0:
		return recon.BadArg("count", "E-TOOL-3", "count is 0 or more")
	case count == 0 && !watched:
		return recon.BadArg("count", "E-TOOL-8", "count 0 runs until stopped, which needs a caller watching the run, as the CLI does: give a count")
	case count > 0 && !watched && need > MaxRun:
		return recon.BadArg("count", "E-TOOL-8", "count and interval make %s, and a run nobody is watching lasts an hour at most", need.Round(time.Second))
	}
	return nil
}

// watchedDefault is a count's default: 0, until stopped, for a caller watching (the CLI, the web
// interface), as a shell's ping runs until Ctrl-C, and def for a caller that waits for the answer, which
// count 0 is refused to (A-4912).
func watchedDefault(ctx context.Context, def int) int {
	if recon.Streaming(ctx) {
		return 0
	}
	return def
}

// Arguments, from the JSON the API hands over.

func str(args map[string]any, k string) string {
	switch v := args[k].(type) {
	case string:
		return v
	case nil:
		return ""
	default:
		return fmt.Sprint(v)
	}
}

func has(args map[string]any, k string) bool {
	v, ok := args[k]
	if !ok || v == nil {
		return false
	}
	s, isStr := v.(string)
	return !isStr || s != ""
}

func num(args map[string]any, k string, def int) int {
	switch v := args[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case int64:
		return int(v)
	case json.Number:
		if n, err := v.Int64(); err == nil {
			return int(n)
		}
	case string:
		if n, err := strconv.Atoi(v); err == nil {
			return n
		}
	}
	return def
}

func flag(args map[string]any, k string) bool {
	switch v := args[k].(type) {
	case bool:
		return v
	case string:
		return v == "yes" || v == "true"
	}
	return false
}

// dur reads a duration, as text such as "500ms", or a number of seconds.
func dur(args map[string]any, k string, def time.Duration) time.Duration {
	switch v := args[k].(type) {
	case string:
		if d, err := schema.ParseDuration(v); err == nil {
			return d
		}
	case float64:
		return time.Duration(v * float64(time.Second))
	case json.Number:
		if f, err := v.Float64(); err == nil {
			return time.Duration(f * float64(time.Second))
		}
	case int:
		return time.Duration(v) * time.Second
	}
	return def
}

// target resolves the address to an IP, in the family asked for (ipv6 yes or no), or the first the
// name has.
func target(ctx context.Context, args map[string]any) (netip.Addr, error) {
	host := str(args, "address")
	if a, err := netip.ParseAddr(host); err == nil {
		a = a.Unmap()
		if has(args, "ipv6") && flag(args, "ipv6") != a.Is6() {
			return netip.Addr{}, recon.BadArg("ipv6", "E-TOOL-4", "%s is not an IPv%d address", host, map[bool]int{true: 6, false: 4}[flag(args, "ipv6")])
		}
		return a, nil
	}
	network := "ip"
	if has(args, "ipv6") {
		network = map[bool]string{true: "ip6", false: "ip4"}[flag(args, "ipv6")]
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, network, host)
	if err != nil || len(ips) == 0 {
		if err == nil {
			err = errors.New("no addresses")
		}
		return netip.Addr{}, recon.BadArg("address", "E-TOOL-4", "%s can't be resolved: %v", host, err)
	}
	return ips[0].Unmap(), nil
}

// source reads src-address: an address, an interface, or <interface>@<pool>. It gives the address to
// send from, in the target's family. An interface with no address in that family is an error, not a
// guess.
func (s *Subsystem) source(e *schema.Effective, spec string, v6 bool) (netip.Addr, error) {
	if spec == "" {
		return netip.Addr{}, nil
	}
	if a, err := netip.ParseAddr(spec); err == nil {
		return a.Unmap(), nil
	}
	if strings.Contains(spec, "@") {
		if s.o.Resolve == nil || e == nil {
			return netip.Addr{}, errors.New(spec + " can't be resolved here")
		}
		v, ok := s.o.Resolve(e, spec)
		if !ok {
			return netip.Addr{}, recon.BadArg("src-address", "E-TOOL-5", "%s has no address now: the interface has none from that pool, or more than one", spec)
		}
		return netip.ParseAddr(v)
	}
	ifc, err := net.InterfaceByName(spec)
	if err != nil {
		return netip.Addr{}, recon.BadArg("src-address", "E-TOOL-5", "%s is not an address or an interface", spec)
	}
	addrs, _ := ifc.Addrs()
	var linkLocal netip.Addr
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		ip := p.Addr().Unmap()
		if ip.Is6() != v6 {
			continue
		}
		if ip.IsLinkLocalUnicast() {
			linkLocal = ip
			continue
		}
		return ip, nil
	}
	if linkLocal.IsValid() {
		return linkLocal, nil
	}
	return netip.Addr{}, recon.BadArg("src-address", "E-TOOL-5", "%s has no IPv%d address", spec, map[bool]int{true: 6, false: 4}[v6])
}

// tableNumber is a routing table's number by its name.
func tableNumber(e *schema.Effective, name string) (uint32, error) {
	if e == nil {
		return 0, errors.New("the running configuration isn't available")
	}
	n, _, ok := ra.TableNumber(e, name)
	if !ok {
		return 0, recon.BadArg("table", "E-TOOL-5", "there is no routing table %s", name)
	}
	return n, nil
}

// look finds a program, so a missing package is said plainly.
func look(path string) (string, error) {
	p, err := exec.LookPath(path)
	if err != nil {
		return "", recon.Unavailable("E-TOOL-6", "%s isn't installed on this box: %v", path, err)
	}
	return p, nil
}

// interrupt asks a program to finish and print its summary, and kills it if it doesn't.
// interruptWait is how long a program has to end after an interrupt before it is killed.
var interruptWait = 3 * time.Second

func interrupt(c *exec.Cmd) {
	c.Cancel = func() error { return c.Process.Signal(os.Interrupt) }
	c.WaitDelay = interruptWait
}

// shell quotes an argv for display.
func shell(argv []string) string {
	var b strings.Builder
	for i, a := range argv {
		if i > 0 {
			b.WriteByte(' ')
		}
		if a == "" || strings.ContainsAny(a, " \t\"'$&;|<>()*?[]{}\\") {
			a = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
		}
		b.WriteString(a)
	}
	return b.String()
}

// ms is a duration in milliseconds, to three places.
func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// live is a writer that sends each line of a program's output to the caller watching, as the program
// prints it, and keeps it all in buf for the result. Output with no watcher is only kept.
func live(ctx context.Context, buf io.Writer) io.Writer {
	if !recon.Streaming(ctx) {
		return buf
	}
	return io.MultiWriter(buf, &lineWriter{ctx: ctx})
}

// maxKept is how much of a program's output a run keeps for its result: the end of it, which holds the
// summary. A run nobody ends, watched, would otherwise hold all of it for as long as it ran.
const maxKept = 1 << 20

// tailBuffer keeps the last max bytes written to it, from the start of a line, and counts the lines it
// let go.
type tailBuffer struct {
	b       []byte
	max     int
	dropped int
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if len(t.b) > 2*t.max {
		t.trim()
	}
	return len(p), nil
}

// trim cuts the front so at most max bytes are left, and the first of them starts a line.
func (t *tailBuffer) trim() {
	if len(t.b) <= t.max {
		return
	}
	cut := len(t.b) - t.max
	if i := bytes.IndexByte(t.b[cut:], '\n'); i >= 0 {
		cut += i + 1
	} else {
		cut = len(t.b)
	}
	t.dropped += bytes.Count(t.b[:cut], []byte{'\n'})
	t.b = append([]byte(nil), t.b[cut:]...)
}

// String is the kept end.
func (t *tailBuffer) String() string {
	t.trim()
	return string(t.b)
}

// Dropped is how many lines were let go.
func (t *tailBuffer) Dropped() int { return t.dropped }

// maxLineBytes is the longest line of a watched run that is held while its end is waited for.
const maxLineBytes = 64 << 10

type lineWriter struct {
	ctx context.Context
	mu  sync.Mutex
	b   []byte
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b = append(w.b, p...)
	for {
		i := bytes.IndexByte(w.b, '\n')
		if i < 0 {
			// A line with no end is cut at the bound and shown as it is: a helper that writes without a
			// newline must not make the core hold all of it.
			if len(w.b) > maxLineBytes {
				recon.Emit(w.ctx, map[string]any{"text": strings.TrimRight(string(w.b), "\r")})
				w.b = nil
			}
			break
		}
		recon.Emit(w.ctx, map[string]any{"text": strings.TrimRight(string(w.b[:i]), "\r")})
		w.b = w.b[i+1:]
	}
	return len(p), nil
}

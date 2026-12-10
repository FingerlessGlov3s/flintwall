// Package run is the box's addon Runner: a supervisor.Machine per addon, driving fw-addon-run in
// the addon's cgroup. The decisions are the supervisor's and unit tested there; this is the glue
// to processes and cgroup files, proved on a box by T-ADDON and T-SANDBOX.
package run

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/addon/host"
	"flintwall.org/flintwall/internal/addon/supervisor"
	"flintwall.org/flintwall/internal/recon/addon"
)

// Options are the runner's.
type Options struct {
	Host       *host.Host
	Helper     string // fw-addon-run
	CgroupRoot string // /sys/fs/cgroup/flintwall.addon
	// Socket gives an addon's API socket on the host, made before it starts (stage 9).
	Socket func(name string) (string, error)
	// CloseSocket closes the socket Socket made, when the addon is stopped, disabled or removed:
	// its listener, its file and its manifest are not kept for the life of the core.
	CloseSocket func(name string)
	PingGID     int
	// LandlockABI reads the kernel's Landlock ABI before each start, for a fake in tests. Nil is
	// the kernel's own.
	LandlockABI func() int
	Log         *slog.Logger
	// Alarm raises or clears an addon's alarm.
	Alarm func(name, message string, raise bool)
	Now   func() time.Time
	// Settle returns once the commit that asked for an addon is over, or ctx ends: the core's
	// commit lock, free. A new addon's first start waits for it, so it starts with that commit's
	// config running and its firewall chain in place. Started at once, inside the commit's apply,
	// the lab's probe read the config from before the commit and missed its own targets. Nil
	// starts at once.
	Settle func(ctx context.Context)
}

// Runner runs addons.
type Runner struct {
	o     Options
	mu    sync.Mutex
	procs map[string]*proc
	// verifyFn and startFn are the package check and the start; tests replace them.
	verifyFn func(name string) error
	startFn  func(*proc) error
}

func (r *Runner) verify(name string) error {
	if r.verifyFn != nil {
		return r.verifyFn(name)
	}
	return r.o.Host.Verify(name)
}

func (r *Runner) startProc(p *proc) error {
	if r.startFn != nil {
		return r.startFn(p)
	}
	return r.start(p)
}

type proc struct {
	name    string
	m       *supervisor.Machine
	want    addon.Want
	running bool // a process is up
	stop    func() error
	kill    func() error
	stats   func() addon.RunStatus
	cancel  context.CancelFunc
	report  string
	// limitWarn is a limit its last start couldn't apply as set, such as an io weight the kernel
	// has no file for.
	limitWarn string
	// rows are its status of its own objects' rows, by path and id, gone with the process.
	rows map[string]map[string]any
}

// New makes a runner.
func New(o Options) *Runner {
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Runner{o: o, procs: map[string]*proc{}}
}

// Run implements addon.Runner.
func (r *Runner) Run(ctx context.Context, name string, w addon.Want) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.procs[name]
	if p != nil {
		p.want = w // live settings: the machine's timers take effect on its next decision
		return nil
	}
	p = &proc{name: name, m: supervisor.New(w.Timers), want: w}
	lctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel
	r.procs[name] = p
	go func() {
		if r.o.Settle != nil {
			r.o.Settle(lctx)
		}
		if lctx.Err() != nil {
			return // stopped before it started
		}
		r.mu.Lock()
		r.do(p, p.m.Enable(r.o.Now()))
		r.mu.Unlock()
		r.tick(lctx, p)
	}()
	return nil
}

// Stop implements addon.Runner. It returns once the process has gone, or stop-timeout and the
// cgroup's kill have passed.
func (r *Runner) Stop(ctx context.Context, name string) error {
	r.mu.Lock()
	p := r.procs[name]
	if p == nil {
		r.mu.Unlock()
		r.closeSocket(name)
		return nil
	}
	r.do(p, p.m.Disable(r.o.Now()))
	r.mu.Unlock()
	deadline := r.o.Now().Add(p.want.Timers.StopTimeout + 5*time.Second)
	for r.o.Now().Before(deadline) {
		r.mu.Lock()
		gone := !p.running
		r.mu.Unlock()
		if gone {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	p.cancel()
	delete(r.procs, name)
	r.closeSocket(name)
	return nil
}

func (r *Runner) closeSocket(name string) {
	if r.o.CloseSocket != nil {
		r.o.CloseSocket(name)
	}
}

// Restart implements addon.Runner.
func (r *Runner) Restart(_ context.Context, name string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.procs[name]; p != nil {
		r.do(p, p.m.Restart(r.o.Now()))
	}
	return nil
}

// Running implements addon.Runner: the addons it's keeping up, whatever their state.
func (r *Runner) Running() map[string]addon.Want {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := map[string]addon.Want{}
	for k, p := range r.procs {
		out[k] = p.want
	}
	return out
}

// Status implements addon.Runner.
func (r *Runner) Status(name string) addon.RunStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.procs[name]
	if p == nil {
		return addon.RunStatus{State: supervisor.Stopped}
	}
	st := addon.RunStatus{}
	if p.stats != nil && p.running {
		st = p.stats()
	}
	st.State, st.Uptime, st.Restarts, st.LastExit, st.Reported = p.m.State(), p.m.Uptime(r.o.Now()), p.m.Restarts(), p.m.LastExit(), p.report
	st.LimitWarnings = p.limitWarn
	return st
}

// Ready is the addon calling ready through its API socket.
func (r *Runner) Ready(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.procs[name]; p != nil {
		r.do(p, p.m.Ready(r.o.Now()))
	}
}

// Report is the addon saying how it is, or that it has failed.
func (r *Runner) Report(name, status string, failed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.procs[name]; p != nil {
		p.report = status
		if failed {
			r.do(p, p.m.ReportedFailed(r.o.Now(), status))
		}
	}
}

// MaxRowStatus is how many rows' status an addon's reports are kept for at once.
const MaxRowStatus = 4096

// RowStatus is the addon reporting a row of its own objects' status.
func (r *Runner) RowStatus(name, path, id string, st map[string]any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.procs[name]; p != nil && p.running {
		if p.rows == nil {
			p.rows = map[string]map[string]any{}
		}
		k := path + " " + id
		if _, ok := p.rows[k]; !ok && len(p.rows) >= MaxRowStatus {
			// Held to a count, whatever the addon sends.
			return
		}
		p.rows[k] = st
	}
}

// ReportedRow is what the addon last reported of a row, or nil: nothing while it isn't running, as
// a stopped addon's last word on a tunnel isn't true any more.
func (r *Runner) ReportedRow(name, path, id string) map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p := r.procs[name]; p != nil && p.running {
		return p.rows[path+" "+id]
	}
	return nil
}

func (r *Runner) tick(ctx context.Context, p *proc) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			r.mu.Lock()
			r.do(p, p.m.Tick(r.o.Now()))
			r.mu.Unlock()
		}
	}
}

// do carries out the machine's actions. Must hold mu.
func (r *Runner) do(p *proc, acts []supervisor.Action) {
	for _, a := range acts {
		switch a.Kind {
		case supervisor.Start:
			if err := r.verify(p.name); err != nil {
				r.do(p, p.m.StartRefused(r.o.Now(), err.Error()))
				continue
			}
			if err := r.startProc(p); err != nil {
				// Only a cause that doesn't mend is a refusal; a passing one is counted as an exit
				// and retried by the backoff (joined up).
				if isRefusal(err) {
					r.do(p, p.m.StartRefused(r.o.Now(), err.Error()))
				} else {
					r.do(p, p.m.StartFailed(r.o.Now(), err.Error()))
				}
			}
		case supervisor.Term:
			if p.stop != nil && p.running {
				p.stop()
			}
		case supervisor.Kill:
			if p.kill != nil && p.running {
				p.kill()
			}
		case supervisor.Alarm, supervisor.ClearAlarm:
			r.o.Log.Warn("addon", "addon", p.name, "alarm", a.Reason, "raised", a.Kind == supervisor.Alarm)
			if r.o.Alarm != nil {
				r.o.Alarm(p.name, a.Reason, a.Kind == supervisor.Alarm)
			}
		}
	}
}

// refusal marks a start error that doesn't mend by itself: the package, the kernel's Landlock or the
// sandbox spec. Any other error from start is retried.
type refusal struct{ error }

func (r refusal) Unwrap() error { return r.error }

func refuse(err error) error { return refusal{err} }

func isRefusal(err error) bool {
	var r refusal
	return errors.As(err, &r)
}

// exited is called by the process's waiter.
func (r *Runner) exited(p *proc, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	p.running, p.rows = false, nil
	r.do(p, p.m.Exited(r.o.Now(), reason))
}

// logWriter sends an addon's output to the addon log topic, a line at a time, at most a few hundred
// lines a second, saying when it dropped some (audit: "Logs").
func logWriter(log *slog.Logger, name, stream string) io.WriteCloser {
	pr, pw := io.Pipe()
	go func() {
		rd := bufio.NewReaderSize(pr, 4096)
		var window time.Time
		n, dropped := 0, 0
		for {
			line, cut, err := readLine(rd, maxLogLine)
			if err != nil && line == "" {
				break
			}
			now := time.Now()
			if now.Sub(window) >= time.Second {
				if dropped > 0 {
					log.Warn("addon output dropped", "topic", "addon", "object", "addon:"+name, "addon", name, "lines", dropped)
				}
				window, n, dropped = now, 0, 0
			}
			if n++; n > 200 {
				dropped++
			} else if cut {
				log.Info(strings.TrimRight(line, "\r")+" [line cut at "+strconv.Itoa(maxLogLine)+" bytes]", "topic", "addon", "object", "addon:"+name, "addon", name, "stream", stream)
			} else {
				log.Info(strings.TrimRight(line, "\r"), "topic", "addon", "object", "addon:"+name, "addon", name, "stream", stream)
			}
			if err != nil {
				break
			}
		}
		if dropped > 0 {
			log.Warn("addon output dropped", "topic", "addon", "object", "addon:"+name, "addon", name, "lines", dropped)
		}
		// The loop ends only when the pipe does, so an addon never meets a closed pipe on a write: a
		// long line is cut and the reading goes on.
		pr.Close()
	}()
	return pw
}

// maxLogLine is the longest output line logged whole; a longer one is cut and says so.
const maxLogLine = 16384

// readLine reads one line of at most max bytes, and discards what is past that to the line's end.
func readLine(rd *bufio.Reader, max int) (line string, cut bool, err error) {
	var buf []byte
	for {
		part, e := rd.ReadSlice('\n')
		if room := max - len(buf); len(part) > room {
			part, cut = part[:room], true
		}
		buf = append(buf, part...)
		switch e {
		case nil:
			return strings.TrimSuffix(string(buf), "\n"), cut, nil
		case bufio.ErrBufferFull:
			continue
		default:
			return string(buf), cut, e
		}
	}
}

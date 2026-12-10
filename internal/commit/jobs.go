package commit

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
)

// A job is a long action that runs whoever listens: started by a request, watched, cancelled, and
// fetched after a reconnect or from another login (A-3475). It lives in memory: a restart of the core
// loses it, and the subsystems that keep their own state still show the outcome in their status.

// The limits on jobs.
const (
	jobKeep          = time.Hour
	maxFinishedUser  = 50
	maxFinishedAll   = 500
	maxRunningUser   = 8
	maxRunningAll    = 32
	jobLines         = 200
	jobProgressEvery = time.Second
)

// Job states.
const (
	JobRunning   = "running"
	JobDone      = "done"
	JobFailed    = "failed"
	JobCancelled = "cancelled"
)

// ErrNoJob is a job that is not there, or not the actor's.
var ErrNoJob = errors.New("no such job: the control plane may have restarted since")

// JobProgress is how far a job is.
type JobProgress struct {
	Done  int64  `json:"done"`
	Total int64  `json:"total,omitempty"`
	Unit  string `json:"unit,omitempty"`
	Text  string `json:"text,omitempty"`
}

// Job is a job as the API shows it.
type Job struct {
	ID       string      `json:"id"`
	Path     string      `json:"path"`
	Selector string      `json:"selector,omitempty"`
	Action   string      `json:"action"`
	User     string      `json:"user"`
	Session  string      `json:"session,omitempty"`
	Via      string      `json:"via,omitempty"`
	State    string      `json:"state"`
	Started  time.Time   `json:"started"`
	Ended    time.Time   `json:"ended,omitzero"`
	Progress JobProgress `json:"progress"`
	Lines    []string    `json:"lines,omitempty"`
	// LinesTotal is how many lines the job has said, of which Lines holds the last ones.
	LinesTotal int              `json:"lines-total,omitempty"`
	Result     map[string]any   `json:"result,omitempty"`
	Problems   []schema.Problem `json:"problems,omitempty"`
	// Cancellable says Cancel works on it.
	Cancellable bool `json:"cancellable,omitempty"`
}

type jobRec struct {
	mu        sync.Mutex
	job       Job
	cancel    context.CancelCauseFunc
	endedAt   time.Duration // on the engine's elapsed clock
	lastEvent time.Duration
	changed   chan struct{} // closed and replaced on every change, for watchers
	taken     bool
	done      chan struct{}
	// need, verb and also are what starting the job needed on its path: cancelling or forgetting it needs the
	// same (A-3938).
	need Perm
	verb string
	also []Perm
}

type jobStore struct {
	mu   sync.Mutex
	jobs map[string]*jobRec
	ctx  context.Context // the engine's own lifetime
	stop context.CancelCauseFunc
	wg   sync.WaitGroup
}

// JobObserver is told of a job's progress (at most once a second) and end, with the user it belongs to:
// the event socket's way to tell that user's pages.
type JobObserver func(event, id, user string)

func (e *Engine) jobsInit() *jobStore {
	e.jobsMu.Lock()
	defer e.jobsMu.Unlock()
	if e.jobs == nil {
		ctx, stop := context.WithCancelCause(context.Background())
		e.jobs = &jobStore{jobs: map[string]*jobRec{}, ctx: ctx, stop: stop}
	}
	return e.jobs
}

// SetJobObserver sets who is told of jobs.
func (e *Engine) SetJobObserver(f JobObserver) {
	e.jobsMu.Lock()
	e.jobObserver = f
	e.jobsMu.Unlock()
}

func (e *Engine) tellJob(event, id, user string) {
	e.jobsMu.Lock()
	f := e.jobObserver
	e.jobsMu.Unlock()
	if f != nil {
		f(event, id, user)
	}
}

// stopJobs cancels what runs and waits for it, when the engine closes.
func (e *Engine) stopJobs() {
	e.jobsMu.Lock()
	js := e.jobs
	e.jobsMu.Unlock()
	if js == nil {
		return
	}
	js.stop(errors.New("the control plane is stopping"))
	js.wg.Wait()
}

func newJobID() string {
	var b [9]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// sweepJobs forgets finished jobs past their time, and the oldest finished ones past the limits.
// The store's lock is held.
func (e *Engine) sweepJobs(js *jobStore) {
	now := e.elapsed()
	type done struct {
		r   *jobRec
		end time.Duration // read under the job's lock
	}
	perUser := map[string][]done{}
	var finished []done
	for id, r := range js.jobs {
		r.mu.Lock()
		fin := r.job.State != JobRunning
		end := r.endedAt
		u := r.job.User
		r.mu.Unlock()
		if fin && now-end > jobKeep {
			delete(js.jobs, id)
			continue
		}
		if fin {
			perUser[u] = append(perUser[u], done{r, end})
			finished = append(finished, done{r, end})
		}
	}
	drop := func(rs []done, keep int) {
		if len(rs) <= keep {
			return
		}
		slices.SortFunc(rs, func(a, b done) int { return int(a.end - b.end) })
		for _, d := range rs[:len(rs)-keep] {
			delete(js.jobs, d.r.job.ID)
		}
	}
	for _, rs := range perUser {
		drop(rs, maxFinishedUser)
	}
	finished = slices.DeleteFunc(finished, func(d done) bool { _, ok := js.jobs[d.r.job.ID]; return !ok })
	drop(finished, maxFinishedAll)
}

// startJob runs fn as a job for the actor and answers at once with the job. The permission, argument
// and audit work has been done by the caller.
func (e *Engine) startJob(a Actor, path, selector, name string, decl schema.Action, args map[string]any, run func(ctx context.Context) (map[string]any, error)) (map[string]any, error) {
	js := e.jobsInit()
	js.mu.Lock()
	e.sweepJobs(js)
	runningUser, runningAll := 0, 0
	for _, r := range js.jobs {
		r.mu.Lock()
		if r.job.State == JobRunning {
			runningAll++
			if r.job.User == a.User {
				runningUser++
			}
		}
		r.mu.Unlock()
	}
	if runningUser >= maxRunningUser || runningAll >= maxRunningAll {
		js.mu.Unlock()
		return nil, refuse(ErrRateLimited, "E-JOB-1", "jobs", path, fmt.Sprintf("too many jobs are running (%d of yours, %d on the box): wait for one to end, or cancel one", runningUser, runningAll))
	}
	ctx, cancel := context.WithCancelCause(js.ctx)
	rec := &jobRec{cancel: cancel, changed: make(chan struct{}), done: make(chan struct{}), need: Perm(decl.NeedsOf()), verb: string(PermWrite)}
	if decl.ReadOnly || rec.need == PermRead {
		rec.verb = string(PermRead)
	}
	for _, n := range decl.Also {
		if n.When == "" && (n.Path == "" || n.Path == path) {
			rec.also = append(rec.also, Perm(n.Perm))
		}
	}
	rec.job = Job{ID: newJobID(), Path: path, Selector: selector, Action: name, User: a.User, Session: a.Session, Via: a.Via,
		State: JobRunning, Started: e.now().UTC(), Cancellable: decl.Cancel}
	js.jobs[rec.job.ID] = rec
	js.wg.Add(1)
	js.mu.Unlock()
	snapshot := e.jobView(rec)
	ctx = recon.WithStream(ctx, func(line map[string]any) {
		text, _ := line["text"].(string)
		if text == "" {
			return
		}
		rec.update(func(j *Job) {
			j.Lines = append(j.Lines, text)
			j.LinesTotal++
			if len(j.Lines) > jobLines {
				j.Lines = j.Lines[len(j.Lines)-jobLines:]
			}
		})
	})
	ctx = recon.WithReport(ctx, func(p recon.ActionProgress) {
		rec.update(func(j *Job) { j.Progress = JobProgress{Done: p.Done, Total: p.Total, Unit: p.Unit, Text: p.Text} })
		now := e.elapsed()
		rec.mu.Lock()
		due := now-rec.lastEvent >= jobProgressEvery || rec.lastEvent == 0
		if due {
			rec.lastEvent = now
		}
		rec.mu.Unlock()
		if due {
			e.tellJob("job.progress", rec.job.ID, a.User)
		}
	})
	go func() {
		defer js.wg.Done()
		out, err := run(ctx)
		cause := context.Cause(ctx)
		rec.update(func(j *Job) {
			j.Ended = e.now().UTC()
			// The time the job is forgotten from is set under the same lock as its state: a sweep that sees a
			// finished job must see when it finished. update holds rec.mu.
			rec.endedAt = e.elapsed()
			switch {
			case err == nil:
				j.State, j.Result = JobDone, out
			case errors.Is(cause, recon.ErrStopped) || errors.Is(err, context.Canceled):
				j.State = JobCancelled
				j.Problems = []schema.Problem{{Severity: schema.SevWarning, Code: "E-JOB-4", Rule: "cancelled", Path: path, Message: "the job was cancelled"}}
				if out != nil {
					j.Result = out
				}
			default:
				j.State = JobFailed
				var ce *Error
				if errors.As(err, &ce) {
					j.Problems = ce.Problems
				} else {
					j.Problems = []schema.Problem{{Severity: schema.SevError, Code: "E-ACTION-FAILED", Rule: "action", Path: path, Message: hideSecretText(decl, args, err.Error())}}
				}
			}
		})
		close(rec.done)
		en := a.entry("job.end")
		en.Path, en.Detail, en.Result = path, name+" "+selector+" "+rec.job.ID, "success"
		if rec.job.State != JobDone {
			en.Result = "failed"
		}
		e.mustAudit(en)
		e.tellJob("job.end", rec.job.ID, a.User)
	}()
	return map[string]any{"job": snapshot}, nil
}

func (r *jobRec) update(f func(*Job)) {
	r.mu.Lock()
	f(&r.job)
	old := r.changed
	r.changed = make(chan struct{})
	r.mu.Unlock()
	close(old)
}

// jobView copies a job for showing.
func (e *Engine) jobView(r *jobRec) Job {
	r.mu.Lock()
	defer r.mu.Unlock()
	j := r.job
	j.Lines = slices.Clone(j.Lines)
	// A key shown once is given by GetJob to its user on the first read and by nothing else: the list, a
	// watch's last line and a cancel's answer never carry it (A-4074).
	if _, has := j.Result["revealed"]; has {
		res := make(map[string]any, len(j.Result))
		for k, v := range j.Result {
			if k != "revealed" {
				res[k] = v
			}
		}
		res["revealed-taken"] = true
		j.Result = res
	}
	return j
}

// jobFor finds a job the actor may see: the user who started it, from any of their sessions, and root on
// the local socket. Anyone else is told there is no such job.
func (e *Engine) jobFor(a Actor, id string) (*jobRec, error) {
	js := e.jobsInit()
	js.mu.Lock()
	defer js.mu.Unlock()
	e.sweepJobs(js)
	r := js.jobs[id]
	if r == nil || !seesJob(a, r.job) {
		return nil, ErrNoJob
	}
	return r, nil
}

// seesJob is whether an actor sees a job: its user's, when the actor may read the job's path (A-3938),
// so a token of the same user scoped elsewhere does not see a backup; root on the local socket sees all.
func seesJob(a Actor, j Job) bool {
	return a.User == j.User && a.CanRead(j.Path) || (a.User == "root" && a.Source == "" && a.Via != "web")
}

// mayStop is whether an actor may cancel or forget a job: what starting it needed (A-3938).
func (r *jobRec) mayStop(a Actor) error {
	if a.User == "root" && a.Source == "" && a.Via != "web" {
		return nil
	}
	if err := a.require(r.need, r.job.Path); err != nil {
		return err
	}
	if a.Allow != nil && !a.Allow(r.job.Path, r.verb) {
		return refuse(ErrForbidden, "E-PERM", "permission", r.job.Path, fmt.Sprintf("user %q's group doesn't allow %s on %s, which this job's action needs", a.User, r.verb, r.job.Path))
	}
	for _, p := range r.also {
		if err := a.require(p, r.job.Path); err != nil {
			return err
		}
	}
	return nil
}

// Jobs lists the actor's jobs, newest first; root on the local socket sees all.
func (e *Engine) Jobs(a Actor) []Job {
	js := e.jobsInit()
	js.mu.Lock()
	e.sweepJobs(js)
	var recs []*jobRec
	for _, r := range js.jobs {
		if seesJob(a, r.job) {
			recs = append(recs, r)
		}
	}
	js.mu.Unlock()
	out := []Job{}
	for _, r := range recs {
		j := e.jobView(r)
		j.Lines = nil
		out = append(out, j)
	}
	slices.SortFunc(out, func(x, y Job) int { return y.Started.Compare(x.Started) })
	return out
}

// GetJob is one job. A result holding revealed (a key shown once) is given to its user on the first
// read and replaced by revealed-taken after (A-3475).
func (e *Engine) GetJob(a Actor, id string) (Job, error) {
	r, err := e.jobFor(a, id)
	if err != nil {
		return Job{}, err
	}
	j := e.jobView(r)
	r.mu.Lock()
	if _, has := r.job.Result["revealed"]; has && r.job.State != JobRunning {
		if a.User == r.job.User && !r.taken {
			r.taken = true
			res := map[string]any{}
			for k, v := range r.job.Result {
				res[k] = v
			}
			j.Result = res
			delete(r.job.Result, "revealed")
			r.job.Result["revealed-taken"] = true
		} else {
			res := map[string]any{}
			for k, v := range j.Result {
				if k != "revealed" {
					res[k] = v
				}
			}
			res["revealed-taken"] = true
			j.Result = res
		}
	}
	r.mu.Unlock()
	return j, nil
}

// WatchJob calls f with the job each time it changes (and once at the start) until it ends, f says
// stop, or ctx is done. It answers the final job.
func (e *Engine) WatchJob(ctx context.Context, a Actor, id string, f func(Job) bool) (Job, error) {
	r, err := e.jobFor(a, id)
	if err != nil {
		return Job{}, err
	}
	for {
		r.mu.Lock()
		ch := r.changed
		fin := r.job.State != JobRunning
		r.mu.Unlock()
		j := e.jobView(r)
		if fin {
			return j, nil
		}
		if !f(j) {
			return j, nil
		}
		select {
		case <-ctx.Done():
			return j, ctx.Err()
		case <-ch:
		}
	}
}

// CancelJob stops a job that can be: E-JOB-3 for one that can't, and a job already over is as it was.
func (e *Engine) CancelJob(a Actor, id string) (Job, error) {
	r, err := e.jobFor(a, id)
	if err != nil {
		return Job{}, err
	}
	if err := r.mayStop(a); err != nil {
		return Job{}, err
	}
	r.mu.Lock()
	can, running := r.job.Cancellable, r.job.State == JobRunning
	r.mu.Unlock()
	if !can {
		return Job{}, refuse(ErrConflict, "E-JOB-3", "cancel", r.job.Path, "this job can't be cancelled part way: "+strings.TrimSpace(r.job.Action)+" carries on until it ends")
	}
	if running {
		r.cancel(recon.ErrStopped)
		select {
		case <-r.done:
		case <-time.After(10 * time.Second):
		}
	}
	return e.jobView(r), nil
}

// ForgetJob removes a finished job.
func (e *Engine) ForgetJob(a Actor, id string) error {
	r, err := e.jobFor(a, id)
	if err != nil {
		return err
	}
	if err := r.mayStop(a); err != nil {
		return err
	}
	r.mu.Lock()
	running := r.job.State == JobRunning
	r.mu.Unlock()
	if running {
		return refuse(ErrConflict, "E-JOB-5", "running", r.job.Path, "the job is still running: cancel it first, or wait")
	}
	js := e.jobsInit()
	js.mu.Lock()
	delete(js.jobs, id)
	js.mu.Unlock()
	return nil
}

// GetJobQuiet checks a job is the actor's, and gives it as it is, without taking a shown-once result.
func (e *Engine) GetJobQuiet(a Actor, id string) (Job, error) {
	r, err := e.jobFor(a, id)
	if err != nil {
		return Job{}, err
	}
	return e.jobView(r), nil
}

type jobsKey struct{}

// WithJobs says the caller wants an action that runs as a job answered with the job, which is how the API
// asks. A caller inside the box that runs an action and wants its result (an addon, the HA update) does
// not set it, and gets the result when the action ends, as before.
func WithJobs(ctx context.Context) context.Context { return context.WithValue(ctx, jobsKey{}, true) }

func jobsAsked(ctx context.Context) bool { v, _ := ctx.Value(jobsKey{}).(bool); return v }

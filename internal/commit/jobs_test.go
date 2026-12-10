package commit_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

// slowSub stands in for a subsystem with long actions: slow waits for release, saying how far it is and
// a line as it goes; stuck cannot be cancelled by its declaration (the engine still cancels its context).
type slowSub struct {
	mu      sync.Mutex
	release chan struct{}
	started chan struct{}
}

func (*slowSub) Name() string                                      { return "slow" }
func (*slowSub) DependsOn() []string                               { return nil }
func (*slowSub) Desired(*schema.Effective) (recon.State, error)    { return struct{}{}, nil }
func (*slowSub) Actual(context.Context) (recon.State, error)       { return struct{}{}, nil }
func (*slowSub) Plan(recon.State, recon.State) []recon.Op          { return nil }
func (*slowSub) Check(context.Context, []recon.Op) error           { return nil }
func (*slowSub) Apply(context.Context, []recon.Op) error           { return nil }
func (*slowSub) Verify(context.Context, recon.State) []recon.Drift { return nil }
func (*slowSub) ActionPaths() []string                             { return []string{"/test/slow"} }
func (s *slowSub) Action(ctx context.Context, _, name string, _ *schema.EffRow, _ string, _ map[string]any) (map[string]any, error) {
	switch name {
	case "fail":
		return nil, recon.BadArg("size", "E-TEST-1", "size is too big")
	case "reveal":
		return map[string]any{"revealed": "the-key", "name": "k"}, nil
	}
	recon.Emit(ctx, map[string]any{"text": "starting"})
	recon.Report(ctx, 1, 4, "steps", "one")
	select {
	case s.started <- struct{}{}:
	default:
	}
	select {
	case <-s.release:
		recon.Report(ctx, 4, 4, "steps", "done")
		return map[string]any{"ok": true}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

var slowObject = schema.Object{Path: "/test/slow", Title: "Slow", Kind: schema.Singleton, Help: "A test.", Actions: []schema.Action{
	{Name: "run", Scope: schema.ScopeObject, Run: schema.RunJob, Cancel: true, Help: "Runs a while."},
	{Name: "stuck", Scope: schema.ScopeObject, Run: schema.RunJob, Help: "Runs a while and cannot be stopped."},
	{Name: "fail", Scope: schema.ScopeObject, Run: schema.RunJob, Help: "Fails."},
	{Name: "reveal", Scope: schema.ScopeObject, Run: schema.RunJob, Help: "Shows a key once."},
	{Name: "plain", Scope: schema.ScopeObject, Help: "Not a job."},
}}

func slowBox(t *testing.T) (*testbox.Box, *slowSub) {
	s := &slowSub{release: make(chan struct{}), started: make(chan struct{}, 8)}
	return testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&slowObject}, Subsystems: []recon.Subsystem{s}}), s
}

func startJob(t *testing.T, b *testbox.Box, a commit.Actor, name string) commit.Job {
	t.Helper()
	out, err := b.Engine.RunAction(commit.WithJobs(context.Background()), a, "/test/slow", "", name, nil)
	if err != nil {
		t.Fatal(err)
	}
	j, ok := out["job"].(commit.Job)
	if !ok {
		t.Fatalf("the answer is not a job: %v", out)
	}
	return j
}

func waitState(t *testing.T, b *testbox.Box, a commit.Actor, id, want string) commit.Job {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		j, err := b.Engine.GetJobQuiet(a, id)
		if err != nil {
			t.Fatal(err)
		}
		if j.State == want {
			return j
		}
		if time.Now().After(deadline) {
			t.Fatalf("the job is %s, not %s: %+v", j.State, want, j)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// A job outlives the request that started it: the answer comes at once, the run goes on, its progress and
// lines are read while it runs, and its result after. Controls: the same action asked for without
// WithJobs (as an addon or the HA update asks) answers its result when it ends, and an action not declared
// a job is never one.
func TestJobOutlivesRequest(t *testing.T) {
	b, s := slowBox(t)
	alice := testbox.Admin("alice")
	j := startJob(t, b, alice, "run")
	if j.State != commit.JobRunning || j.ID == "" || j.User != "alice" {
		t.Fatalf("%+v", j)
	}
	<-s.started
	deadline := time.Now().Add(3 * time.Second)
	var mid commit.Job
	for mid.Progress.Done == 0 && time.Now().Before(deadline) {
		mid, _ = b.Engine.GetJob(alice, j.ID)
		time.Sleep(5 * time.Millisecond)
	}
	if mid.State != commit.JobRunning || mid.Progress.Done != 1 || mid.Progress.Total != 4 || mid.Progress.Unit != "steps" || len(mid.Lines) != 1 || mid.Lines[0] != "starting" {
		t.Errorf("midway: %+v", mid)
	}
	close(s.release)
	done := waitState(t, b, alice, j.ID, commit.JobDone)
	if done.Result["ok"] != true || done.Progress.Done != 4 || done.Ended.IsZero() {
		t.Errorf("done: %+v", done)
	}
	// Control: no WithJobs, no job.
	s2 := &slowSub{release: make(chan struct{}), started: make(chan struct{}, 8)}
	close(s2.release)
	b2 := testbox.NewWith(t, testbox.With{Objects: []*schema.Object{&slowObject}, Subsystems: []recon.Subsystem{s2}})
	out, err := b2.Engine.RunAction(context.Background(), alice, "/test/slow", "", "run", nil)
	if err != nil || out["ok"] != true {
		t.Errorf("without the job request: %v %v", out, err)
	}
	if out, err := b2.Engine.RunAction(commit.WithJobs(context.Background()), alice, "/test/slow", "", "plain", nil); err == nil {
		if _, isJob := out["job"]; isJob {
			t.Error("an action not declared a job became one")
		}
	}
}

// Cancel stops a job that can be stopped and ends it cancelled, and refuses one that cannot with
// E-JOB-3, which carries on (the control).
func TestJobCancel(t *testing.T) {
	b, s := slowBox(t)
	alice := testbox.Admin("alice")
	j := startJob(t, b, alice, "run")
	<-s.started
	got, err := b.Engine.CancelJob(alice, j.ID)
	if err != nil || got.State != commit.JobCancelled {
		t.Fatalf("%+v %v", got, err)
	}
	k := startJob(t, b, alice, "stuck")
	<-s.started
	_, err = b.Engine.CancelJob(alice, k.ID)
	var ce *commit.Error
	if !errors.As(err, &ce) || ce.Problems[0].Code != "E-JOB-3" {
		t.Errorf("cancelling a job that can't be: %v", err)
	}
	if j2, _ := b.Engine.GetJob(alice, k.ID); j2.State != commit.JobRunning {
		t.Errorf("the refused cancel stopped it: %s", j2.State)
	}
	close(s.release)
	waitState(t, b, alice, k.ID, commit.JobDone)
	if err := b.Engine.ForgetJob(alice, k.ID); err != nil {
		t.Error(err)
	}
	if _, err := b.Engine.GetJob(alice, k.ID); !errors.Is(err, commit.ErrNoJob) {
		t.Errorf("a forgotten job: %v", err)
	}
}

// Only the user who started a job sees it, from any of their sessions; another user is told there is no
// such job (404), root on the local socket sees all; the control is the same job read by its own user.
func TestJobVisibility(t *testing.T) {
	b, s := slowBox(t)
	alice, bob := testbox.Admin("alice"), testbox.Admin("bob")
	j := startJob(t, b, alice, "run")
	<-s.started
	if _, err := b.Engine.GetJob(bob, j.ID); !errors.Is(err, commit.ErrNoJob) {
		t.Errorf("another user: %v", err)
	}
	if len(b.Engine.Jobs(bob)) != 0 {
		t.Error("another user's list holds it")
	}
	alice2 := alice
	alice2.Session = "another-login"
	if _, err := b.Engine.GetJob(alice2, j.ID); err != nil {
		t.Errorf("the same user from another session: %v", err)
	}
	root := commit.Actor{User: "root", Via: "api", Perms: commit.AllPerms()}
	if _, err := b.Engine.GetJob(root, j.ID); err != nil || len(b.Engine.Jobs(root)) != 1 {
		t.Errorf("root on the local socket: %v", err)
	}
	remoteRoot := root
	remoteRoot.Source = "192.0.2.9"
	if _, err := b.Engine.GetJob(remoteRoot, j.ID); !errors.Is(err, commit.ErrNoJob) {
		t.Errorf("root from the network: %v", err)
	}
	close(s.release)
}

// Nine jobs of one user are refused at the ninth (429, E-JOB-1), and another user can still start one.
func TestJobLimits(t *testing.T) {
	b, s := slowBox(t)
	alice, bob := testbox.Admin("alice"), testbox.Admin("bob")
	for i := 0; i < 8; i++ {
		startJob(t, b, alice, "run")
	}
	_, err := b.Engine.RunAction(commit.WithJobs(context.Background()), alice, "/test/slow", "", "run", nil)
	var ce *commit.Error
	if !errors.As(err, &ce) || ce.Kind != commit.ErrRateLimited || ce.Problems[0].Code != "E-JOB-1" {
		t.Errorf("the ninth: %v", err)
	}
	startJob(t, b, bob, "run")
	close(s.release)
}

// A failed job holds the problem the action gave, with its field; a result with a revealed key gives it
// once, to its user, and then says it was taken.
func TestJobFailureAndRevealedOnce(t *testing.T) {
	b, _ := slowBox(t)
	alice, bob := testbox.Admin("alice"), testbox.Admin("bob")
	f := waitState(t, b, alice, startJob(t, b, alice, "fail").ID, commit.JobFailed)
	if len(f.Problems) != 1 || f.Problems[0].Field != "size" || f.Problems[0].Code != "E-TEST-1" {
		t.Errorf("%+v", f.Problems)
	}
	id := startJob(t, b, alice, "reveal").ID
	waitState(t, b, alice, id, commit.JobDone)
	first, _ := b.Engine.GetJob(alice, id)
	if first.Result["revealed"] != "the-key" {
		t.Errorf("the first read: %v", first.Result)
	}
	second, _ := b.Engine.GetJob(alice, id)
	if _, still := second.Result["revealed"]; still || second.Result["revealed-taken"] != true || second.Result["name"] != "k" {
		t.Errorf("the second read: %v", second.Result)
	}
	_ = bob
}

// A-3938: a job is held to its path. alice starts one; her own actor scoped elsewhere (a token's
// rules, /test/other only) is told there is no such job and does not list it, and her actor that reads the path
// but lacks the commit the action needed sees it and is refused its cancel and its forget (E-PERM). Controls:
// her actor that holds what starting it needed cancels it. Token sources of both families.
func TestJobIsHeldToItsPath(t *testing.T) {
	for _, src := range []string{"192.0.2.5", "2001:db8::5"} {
		t.Run(src, func(t *testing.T) {
			b, s := slowBox(t)
			alice := testbox.Admin("alice")
			j := startJob(t, b, alice, "run")
			<-s.started
			elsewhere := commit.Actor{User: "alice", Via: "api", Token: "alice/narrow", Source: src, Perms: map[commit.Perm]bool{commit.PermRead: true, commit.PermCommit: true},
				Allow: func(path, _ string) bool { return path == "/test/other" }}
			if _, err := b.Engine.GetJob(elsewhere, j.ID); !errors.Is(err, commit.ErrNoJob) {
				t.Errorf("a token of hers scoped elsewhere reads the job: %v", err)
			}
			if len(b.Engine.Jobs(elsewhere)) != 0 {
				t.Error("a token of hers scoped elsewhere lists the job")
			}
			if _, err := b.Engine.CancelJob(elsewhere, j.ID); !errors.Is(err, commit.ErrNoJob) {
				t.Errorf("a token of hers scoped elsewhere cancels the job: %v", err)
			}
			reader := commit.Actor{User: "alice", Via: "api", Token: "alice/reader", Source: src, Perms: map[commit.Perm]bool{commit.PermRead: true},
				Allow: func(path, verb string) bool { return path == "/test/slow" }}
			if _, err := b.Engine.GetJob(reader, j.ID); err != nil {
				t.Errorf("control: a reader of the path sees the job: %v", err)
			}
			if _, err := b.Engine.CancelJob(reader, j.ID); problemCode(err) != "E-PERM" {
				t.Errorf("a reader of the path without commit cancels the job: %v", err)
			}
			if j2, _ := b.Engine.GetJob(alice, j.ID); j2.State != commit.JobRunning {
				t.Fatalf("a refused cancel stopped it: %s", j2.State)
			}
			if got, err := b.Engine.CancelJob(alice, j.ID); err != nil || got.State != commit.JobCancelled {
				t.Fatalf("control: alice cancels it: %+v %v", got, err)
			}
			if err := b.Engine.ForgetJob(reader, j.ID); problemCode(err) != "E-PERM" {
				t.Errorf("a reader of the path without commit forgets the job: %v", err)
			}
			if err := b.Engine.ForgetJob(alice, j.ID); err != nil {
				t.Errorf("control: alice forgets it: %v", err)
			}
		})
	}
}

// A finished job is never forgotten as "ended more than an hour ago" because a sweep saw its state
// before its end time: on a core that has been up for over an hour a job that has just ended, with its restore's
// report or a key shown once, is still there for its watcher to read. A sweep runs on every read of a job, so
// readers hammer the jobs while short ones end. Control: the clock is past the hour (else the old read, end time
// zero, is not "old"), and the jobs do end (each is read as failed, which is the state its end leaves).
func TestAFinishedJobIsNeverSweptAsOld(t *testing.T) {
	b, _ := slowBox(t)
	b.Clock.Advance(3 * time.Hour)
	alice := testbox.Admin("alice")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					b.Engine.GetJobQuiet(alice, "no-such-job") // a read sweeps
				}
			}
		}()
	}
	defer func() { close(stop); wg.Wait() }()
	ended := 0
	for i := 0; i < 400; i++ {
		id := startJob(t, b, alice, "fail").ID
		deadline := time.Now().Add(5 * time.Second)
		for {
			j, err := b.Engine.GetJobQuiet(alice, id)
			if err != nil {
				t.Fatalf("job %d: a job that was just started was forgotten before it was read as ended: %v", i, err)
			}
			if j.State == commit.JobFailed {
				ended++
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("job %d never ended: %+v", i, j)
			}
		}
		b.Engine.ForgetJob(alice, id)
	}
	if ended != 400 {
		t.Errorf("%d of 400 jobs ended", ended)
	}
}

// A-4074: a key shown once is given by the job's first read and by nothing else. The list, a
// watch of a job that has ended and a cancel's answer never carry it, whichever is asked first; the first
// read still gets it after them (the control).
func TestRevealedIsGivenByTheFirstReadOnly(t *testing.T) {
	b, _ := slowBox(t)
	alice := testbox.Admin("alice")
	id := startJob(t, b, alice, "reveal").ID
	waitState(t, b, alice, id, commit.JobDone)
	for _, j := range b.Engine.Jobs(alice) {
		if _, has := j.Result["revealed"]; has {
			t.Errorf("the list carries the key: %v", j.Result)
		}
	}
	w, err := b.Engine.WatchJob(context.Background(), alice, id, func(commit.Job) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	if _, has := w.Result["revealed"]; has {
		t.Errorf("a watch's last job carries the key: %v", w.Result)
	}
	// The cancel of a job already over answers as it was (E-JOB-3 here: it is not cancellable); whatever it
	// answers does not hold the key.
	if j, _ := b.Engine.CancelJob(alice, id); j.Result["revealed"] != nil {
		t.Errorf("a cancel's answer carries the key: %v", j.Result)
	}
	first, err := b.Engine.GetJob(alice, id)
	if err != nil || first.Result["revealed"] != "the-key" {
		t.Errorf("control: the first read after them: %v %v", err, first.Result)
	}
}

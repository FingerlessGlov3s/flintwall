package container

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/container/ctl"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/all"
	ct "flintwall.org/flintwall/internal/schema/container"
	"flintwall.org/flintwall/internal/schema/statuscheck"
)

// tagMgr names digest for every resolve and pull, and reports statuses.
type tagMgr struct {
	digest   string
	statuses []ctl.Status
	ops      []string
}

func (m *tagMgr) Call(r ctl.Request) (ctl.Response, error) {
	m.ops = append(m.ops, r.Op)
	b, _ := json.Marshal(map[string]string{"digest": m.digest, "signature-state": "verified"})
	return ctl.Response{OK: true, Result: b, Statuses: m.statuses}, nil
}

type committer struct {
	quiet   string
	commits []string
	quietly []bool
	cfg     **schema.Config // set as the commit says, so the next tick sees it
	// fail makes the next commit fail with this error, once.
	fail error
}

func (c *committer) Quiet() string { return c.quiet }
func (c *committer) Commit(_ context.Context, rows []Staged, msg string, whenQuiet bool) error {
	if err := c.fail; err != nil {
		c.fail = nil
		return err
	}
	c.commits = append(c.commits, msg)
	c.quietly = append(c.quietly, whenQuiet)
	reg, _ := all.Registry()
	b := (*c.cfg).Edit()
	for _, r := range rows {
		if r.Path == ct.Path {
			row, _ := (*c.cfg).Row(ct.Path, r.ID)
			v, _ := reg.Object(ct.Path).Field("image").Type.Normalize(r.Fields["image"])
			b.Put(ct.Path, row.With("image", v))
		}
	}
	*c.cfg = b.Done()
	return nil
}

func withPolicy(t *testing.T, policy string) *schema.Config {
	reg, _ := all.Registry()
	cfg := netCfg(t, "")
	row, _ := cfg.Row(ct.Path, ctID)
	b := cfg.Edit()
	for k, v := range map[string]any{"update-policy": policy, "health-command": []any{"/bin/true"}, "update-health-wait": "5m"} {
		val, err := reg.Object(ct.Path).Field(k).Type.Normalize(v)
		if err != nil {
			t.Fatal(err)
		}
		row = row.With(k, val)
	}
	b.Put(ct.Path, row)
	return b.Done()
}

func updSetup(t *testing.T, policy string) (*Subsystem, *tagMgr, *committer, **schema.Config, *time.Time) {
	s, o, _ := setup()
	o.running = true
	m := &tagMgr{digest: ct.SampleDigest}
	s.o.Manager = m
	now := time.Unix(1_000_000, 0)
	s.clock = func() time.Time { return now }
	cfg := withPolicy(t, policy)
	return s, m, &committer{cfg: &cfg}, &cfg, &now
}

var newDigest = "sha256:" + strings.Repeat("d", 64)

func TestManualNeverLooks(t *testing.T) {
	s, m, c, cfg, _ := updSetup(t, "manual")
	m.digest = newDigest
	s.CheckUpdates(context.Background(), *cfg, c)
	for _, op := range m.ops {
		if op == "resolve" {
			t.Error("manual resolved its tag")
		}
	}
	if len(c.commits) != 0 {
		t.Error("manual committed")
	}
}

// notify: an alarm and update-available while the tag names another digest, and no commit.
func TestNotifyRaisesAnEventOnly(t *testing.T) {
	s, m, c, cfg, now := updSetup(t, "notify")
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(s.updateAlerts(*cfg)) != 0 {
		t.Error("an alarm with the tag on the pinned digest")
	}
	m.digest = newDigest
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(s.updateAlerts(*cfg)) != 0 {
		t.Error("looked again before update-check-interval")
	}
	*now = now.Add(24 * time.Hour)
	s.CheckUpdates(context.Background(), *cfg, c)
	al := s.updateAlerts(*cfg)
	if len(al) != 1 || !strings.HasPrefix(al[0].Kind, "container-update-available:") || !strings.Contains(al[0].Detail, newDigest) {
		t.Errorf("%v", al)
	}
	out := map[string]any{}
	s.updateStatus(ctID, out)
	if out["update-available"] != newDigest {
		t.Errorf("status %v", out)
	}
	if len(c.commits) != 0 {
		t.Errorf("notify committed: %v", c.commits)
	}
}

// auto: a commit as the system, only when quiet, then a health wait on the new digest.
func TestAutoCommitsWhenQuietAndKeepsAHealthyUpdate(t *testing.T) {
	s, m, c, cfg, now := updSetup(t, "auto")
	m.digest = newDigest
	c.quiet = "1 candidates are open"
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 0 {
		t.Fatal("auto committed with an operator's candidate open")
	}
	c.quiet = ""
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 1 || !c.quietly[0] || !strings.Contains(c.commits[0], newDigest) {
		t.Fatalf("%v %v", c.commits, c.quietly)
	}
	if img := (*cfg).Rows(ct.Path)[0].Get("image").Str(); !strings.HasSuffix(img, newDigest) {
		t.Fatalf("pinned %s", img)
	}
	// The old digest still running and healthy isn't the update being healthy.
	m.statuses = []ctl.Status{{ID: ctID, State: "running", Health: "healthy", Digest: ct.SampleDigest}}
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if _, ok := s.up.watching[ctID]; !ok {
		t.Fatal("the wait ended on the old digest's health")
	}
	m.statuses = []ctl.Status{{ID: ctID, State: "running", Health: "healthy", Digest: newDigest}}
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if _, ok := s.up.watching[ctID]; ok || len(c.commits) != 1 {
		t.Errorf("a healthy update: watching %v, commits %v", s.up.watching, c.commits)
	}
}

// auto: not healthy within update-health-wait is reverted, without waiting for quiet, and that
// digest isn't taken again.
func TestAutoRevertsAnUnhealthyUpdate(t *testing.T) {
	s, m, c, cfg, now := updSetup(t, "auto")
	old := (*cfg).Rows(ct.Path)[0].Get("image").Str()
	m.digest = newDigest
	s.CheckUpdates(context.Background(), *cfg, c)
	m.statuses = []ctl.Status{{ID: ctID, State: "running", Health: "starting", Digest: newDigest}}
	c.quiet = "safe mode is held"
	*now = now.Add(4 * time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 1 {
		t.Fatalf("reverted inside the wait: %v", c.commits)
	}
	*now = now.Add(2 * time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 2 || c.quietly[1] || !strings.Contains(c.commits[1], "back to "+old) {
		t.Fatalf("%v %v", c.commits, c.quietly)
	}
	if img := (*cfg).Rows(ct.Path)[0].Get("image").Str(); img != old {
		t.Errorf("pinned %s after the revert", img)
	}
	al := s.updateAlerts(*cfg)
	if len(al) != 1 || !strings.HasPrefix(al[0].Kind, "container-update-reverted:") {
		t.Errorf("%v", al)
	}
	// The tag still names the bad digest: auto leaves it.
	c.quiet = ""
	*now = now.Add(48 * time.Hour)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 2 {
		t.Errorf("auto took a reverted digest again: %v", c.commits)
	}
}

// A container that fails outright is reverted at once.
func TestAutoRevertsAFailedContainerAtOnce(t *testing.T) {
	s, m, c, cfg, now := updSetup(t, "auto")
	m.digest = newDigest
	s.CheckUpdates(context.Background(), *cfg, c)
	m.statuses = []ctl.Status{{ID: ctID, State: "failed", Digest: newDigest}}
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 2 {
		t.Errorf("%v", c.commits)
	}
}

// restart is a new core: a fresh subsystem on the same OS, manager, clock and kept file.
func restart(s *Subsystem, file string) *Subsystem {
	o := s.o
	o.UpdatesFile = file
	n := New(o)
	n.clock = s.clock
	return n
}

// keptSetup is updSetup with auto's state kept in a file.
func keptSetup(t *testing.T) (*Subsystem, *tagMgr, *committer, **schema.Config, *time.Time, string) {
	s, m, c, cfg, now := updSetup(t, "auto")
	file := filepath.Join(t.TempDir(), "container", "updates.json")
	s = restart(s, file)
	return s, m, c, cfg, now, file
}

// M13-5: a core restart in the middle of auto's health wait carries on the wait with its deadline,
// and reverts once the deadline passes. The control: the same restart with nothing kept leaves the
// update unwatched, which is what the file is for.
func TestAutoHealthWaitSurvivesARestart(t *testing.T) {
	for _, kept := range []bool{true, false} {
		s, m, c, cfg, now, file := keptSetup(t)
		old := (*cfg).Rows(ct.Path)[0].Get("image").Str()
		m.digest = newDigest
		s.CheckUpdates(context.Background(), *cfg, c)
		if len(c.commits) != 1 {
			t.Fatalf("no update: %v", c.commits)
		}
		deadline := s.up.watching[ctID].deadline
		if !kept {
			file = ""
		}
		s2 := restart(s, file)
		m.statuses = []ctl.Status{{ID: ctID, State: "running", Health: "starting", Digest: newDigest}}
		*now = now.Add(2 * time.Minute)
		s2.CheckUpdates(context.Background(), *cfg, c)
		out := map[string]any{}
		s2.updateStatus(ctID, out)
		if !kept {
			if _, ok := out["update-health-wait-until"]; ok {
				t.Fatal("control: a wait with nothing kept")
			}
			*now = now.Add(10 * time.Minute)
			s2.CheckUpdates(context.Background(), *cfg, c)
			if len(c.commits) != 1 {
				t.Fatalf("control: reverted with nothing kept: %v", c.commits)
			}
			continue
		}
		// The wait is counted again from the first tick after the restart, here two minutes in: the
		// kept deadline is not the one it runs to.
		restarted := now.Add(5 * time.Minute)
		// The core holds the value to the type /container declares for it (A-3594).
		reg, _ := all.Registry()
		if seen := statuscheck.Check(t, reg.Object(ct.Path), out); !slices.Contains(seen, "update-health-wait-until") {
			t.Fatalf("the wait was not held to its type: %v", seen)
		}
		if got, ok := out["update-health-wait-until"].(time.Time); !ok || !got.Equal(restarted) || got.Equal(deadline) {
			t.Fatalf("the wait after a restart: %v, want %v (the kept one was %v)", out, restarted, deadline)
		}
		if len(c.commits) != 1 {
			t.Fatalf("reverted before the deadline: %v", c.commits)
		}
		*now = now.Add(4 * time.Minute)
		s2.CheckUpdates(context.Background(), *cfg, c)
		if len(c.commits) != 1 {
			t.Fatalf("reverted inside the restarted wait: %v", c.commits)
		}
		*now = now.Add(2 * time.Minute)
		s2.CheckUpdates(context.Background(), *cfg, c)
		if len(c.commits) != 2 || !strings.Contains(c.commits[1], "back to "+old) {
			t.Fatalf("no revert at the end of the restarted wait: %v", c.commits)
		}
	}
}

// M13-5: a digest auto reverted from isn't taken again after a restart. The control: the same tick
// with the file removed takes it, so the tag really does name it.
func TestRevertedDigestNotRetakenAfterRestart(t *testing.T) {
	s, m, c, cfg, now, file := keptSetup(t)
	m.digest = newDigest
	s.CheckUpdates(context.Background(), *cfg, c)
	m.statuses = []ctl.Status{{ID: ctID, State: "failed", Digest: newDigest}}
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 2 {
		t.Fatalf("no revert: %v", c.commits)
	}
	m.statuses = nil
	*now = now.Add(48 * time.Hour)
	s2 := restart(s, file)
	s2.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 2 {
		t.Fatalf("a reverted digest taken again after a restart: %v", c.commits)
	}
	if al := s2.updateAlerts(*cfg); len(al) != 1 || !strings.HasPrefix(al[0].Kind, "container-update-reverted:") {
		t.Errorf("the revert's alarm after a restart: %v", al)
	}
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	s3 := restart(s, file)
	s3.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 3 || !strings.Contains(c.commits[2], newDigest) {
		t.Fatalf("control: with nothing kept the digest wasn't taken: %v", c.commits)
	}
}

// M13-5: a kept file that doesn't read holds auto: no update, an alarm, and the file left as it was.
// notify's half carries on. The control: once the file is gone, auto updates on the next tick.
func TestUnreadableUpdatesFileHoldsAuto(t *testing.T) {
	for _, bad := range []string{"{not json", `{"version":9}`, `{"version":1,"watching":{"x":{"digest":""}}}`, `{"version":1,"extra":true}`, ""} {
		s, m, c, cfg, _, file := keptSetup(t)
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		m.digest = newDigest
		s.CheckUpdates(context.Background(), *cfg, c)
		if len(c.commits) != 0 {
			t.Fatalf("%q: auto updated with its kept state unreadable: %v", bad, c.commits)
		}
		al := s.updateAlerts(*cfg)
		if len(al) != 1 || al[0].Kind != "container-update-state-unreadable" {
			t.Errorf("%q: alarms %v", bad, al)
		}
		out := map[string]any{}
		s.updateStatus(ctID, out)
		if out["update-available"] != newDigest || !strings.Contains(fmt.Sprint(out["update-check-error"]), "holds") {
			t.Errorf("%q: status %v", bad, out)
		}
		// The second lock: nothing writes over a file that didn't read, whoever asks.
		if err := s.up.save(); err == nil {
			t.Errorf("%q: saved over an unreadable file", bad)
		}
		if b, _ := os.ReadFile(file); string(b) != bad {
			t.Errorf("%q: the unreadable file was written over: %q", bad, b)
		}
		if err := os.Remove(file); err != nil {
			t.Fatal(err)
		}
		s.up.next = map[string]time.Time{}
		s.CheckUpdates(context.Background(), *cfg, c)
		if len(c.commits) != 1 {
			t.Fatalf("%q: control: no update once the file was removed: %v", bad, c.commits)
		}
		if len(s.updateAlerts(*cfg)) != 0 {
			t.Errorf("%q: the alarm stayed", bad)
		}
		if _, err := os.Stat(file); err != nil {
			t.Errorf("%q: the wait wasn't kept: %v", bad, err)
		}
	}
}

// A kept wait whose digest config doesn't pin (its commit never landed, or an operator pinned
// something else) is dropped, not reverted: auto never puts back over an operator. The control is
// TestAutoHealthWaitSurvivesARestart, where the pinned digest is the wait's and it reverts.
func TestKeptWaitForAnotherDigestIsDropped(t *testing.T) {
	s, m, c, cfg, now, file := keptSetup(t)
	other := "sha256:" + strings.Repeat("e", 64)
	k := keptUpdates{Version: updatesVersion, Watching: map[string]keptWatch{ctID: {Name: "web", Old: "x", New: "y", Digest: other, Deadline: now.Add(-time.Minute)}}}
	b, _ := json.Marshal(k)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	m.statuses = []ctl.Status{{ID: ctID, State: "failed", Digest: ct.SampleDigest}}
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 0 {
		t.Fatalf("reverted a wait config doesn't pin: %v", c.commits)
	}
	if _, ok := s.up.watching[ctID]; ok {
		t.Error("the wait stayed")
	}
	got, _ := os.ReadFile(file)
	if strings.Contains(string(got), other) {
		t.Errorf("the dropped wait is still kept: %s", got)
	}
}

// Found on the lab: a container turned from notify to auto, with the update already seen, waited out
// update-check-interval before auto took it. A changed policy is looked at on the next tick. The
// control: the same tick with the policy unchanged takes nothing.
func TestPolicyChangeIsLookedAtAtOnce(t *testing.T) {
	s, m, c, cfg, now := updSetup(t, "notify")
	m.digest = newDigest
	s.CheckUpdates(context.Background(), *cfg, c)
	if s.up.available[ctID] != newDigest {
		t.Fatalf("notify didn't see the update: %v", s.up.available)
	}
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 0 {
		t.Fatal("control: notify committed")
	}
	reg, _ := all.Registry()
	row, _ := (*cfg).Row(ct.Path, ctID)
	v, _ := reg.Object(ct.Path).Field("update-policy").Type.Normalize("auto")
	b := (*cfg).Edit()
	b.Put(ct.Path, row.With("update-policy", v))
	*cfg = b.Done()
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 1 || !strings.Contains(c.commits[0], newDigest) {
		t.Errorf("auto waited for the old check: %v", c.commits)
	}
}

// reentrant commits as the engine does: its reconcile pass reads the subsystem's alerts and status.
type reentrant struct {
	committer
	s *Subsystem
}

func (r *reentrant) Commit(ctx context.Context, rows []Staged, msg string, q bool) error {
	r.s.updateAlerts(*r.cfg)
	r.s.updateStatus(ctID, map[string]any{})
	return r.committer.Commit(ctx, rows, msg, q)
}

// Found on the lab: auto's commit ran a reconcile pass, which read the alerts, which waited for the
// lock CheckUpdates held across the commit: the core deadlocked. Both the update and its revert
// commit here with a pass reading in the middle. The control is the plain committer's tests above.
func TestAutoCommitDoesNotHoldTheLock(t *testing.T) {
	s, m, c, cfg, now := updSetup(t, "auto")
	r := &reentrant{committer: *c, s: s}
	r.cfg = cfg
	m.digest = newDigest
	done := make(chan struct{})
	go func() {
		s.CheckUpdates(context.Background(), *cfg, r)
		m.statuses = []ctl.Status{{ID: ctID, State: "failed", Digest: newDigest}}
		*now = now.Add(time.Minute)
		s.CheckUpdates(context.Background(), *cfg, r)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a commit that reads the alerts deadlocked")
	}
	if len(r.commits) != 2 {
		t.Errorf("update and revert: %v", r.commits)
	}
}

// auto: an update whose commit is refused (A-2520: two containers on one tag, the second one's image row a
// duplicate of the first's from the same tick's view of the config) is tried again on the next tick, not
// after update-check-interval.
func TestAutoRetriesARefusedCommitNextTick(t *testing.T) {
	s, m, c, cfg, now := updSetup(t, "auto")
	m.digest = newDigest
	c.fail = errors.New("rejected: digest already used by another row")
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 0 {
		t.Fatalf("a refused commit counted: %v", c.commits)
	}
	if out := map[string]any{}; func() bool { s.updateStatus(ctID, out); return out["update-check-error"] == nil }() {
		t.Error("the refusal is not shown")
	}
	// Control: a minute later it is tried, and lands. Before the fix it waited for the 24 hour interval.
	*now = now.Add(time.Minute)
	s.CheckUpdates(context.Background(), *cfg, c)
	if len(c.commits) != 1 {
		t.Fatalf("not tried again a minute later: %v", c.commits)
	}
}

// auto remembers every digest it reverted from, not only the last: a tag that goes to bad
// A (reverted), then bad B (reverted), then back to A is not followed to A again, and that holds
// across a restart. Controls: B was taken the first time it appeared, and a new digest C is taken.
func TestEarlierRevertedDigestsAreKept(t *testing.T) {
	s, m, c, cfg, now, file := keptSetup(t)
	ctx := context.Background()
	digestB := "sha256:" + strings.Repeat("e", 64)
	digestC := "sha256:" + strings.Repeat("f", 64)
	bad := func(d string) {
		t.Helper()
		before := len(c.commits)
		m.digest = d
		*now = now.Add(48 * time.Hour)
		s.CheckUpdates(ctx, *cfg, c)
		if len(c.commits) != before+1 {
			t.Fatalf("%s was not taken: %v", d, c.commits)
		}
		m.statuses = []ctl.Status{{ID: ctID, State: "failed", Digest: d}}
		*now = now.Add(time.Minute)
		s.CheckUpdates(ctx, *cfg, c)
		m.statuses = nil
		if len(c.commits) != before+2 {
			t.Fatalf("%s was not reverted: %v", d, c.commits)
		}
	}
	bad(newDigest)
	bad(digestB)
	n := len(c.commits)
	m.digest = newDigest
	*now = now.Add(48 * time.Hour)
	s = restart(s, file)
	s.CheckUpdates(ctx, *cfg, c)
	if len(c.commits) != n {
		t.Fatalf("the first reverted digest was taken again: %v", c.commits[n:])
	}
	m.digest = digestC
	*now = now.Add(48 * time.Hour)
	s.CheckUpdates(ctx, *cfg, c)
	if len(c.commits) != n+1 || !strings.Contains(c.commits[n], digestC) {
		t.Fatalf("control: a new digest wasn't taken: %v", c.commits[n:])
	}
}

// A kept file written when only one digest was kept still reads.
func TestKeptFileWithOneRefusedDigestStillReads(t *testing.T) {
	var k keptUpdates
	if err := json.Unmarshal([]byte(`{"version":1,"watching":{},"refused":{"c1":"sha256:aa"},"reverted":{}}`), &k); err != nil {
		t.Fatal(err)
	}
	if got := []string(k.Refused["c1"]); len(got) != 1 || got[0] != "sha256:aa" {
		t.Fatalf("%v", got)
	}
}

// slowMgr is a manager whose resolve and pull wait for release, as a registry that accepts a connection and
// says nothing does.
type slowMgr struct {
	tagMgr
	entered chan struct{}
	release chan struct{}
}

func (m *slowMgr) Call(r ctl.Request) (ctl.Response, error) {
	if r.Op == "resolve" || r.Op == "pull" {
		m.entered <- struct{}{}
		<-m.release
	}
	return m.tagMgr.Call(r)
}

// While a registry is slow to answer a tag, or a pull is under way, a commit's alerts and a
// container's status are answered at once. The control: with the check not running the same reads answer.
func TestSlowRegistryDoesNotHoldTheStatusReads(t *testing.T) {
	for _, policy := range []string{"notify", "auto"} {
		t.Run(policy, func(t *testing.T) {
			s, m, c, cfg, _ := updSetup(t, policy)
			m.digest = newDigest
			sm := &slowMgr{tagMgr: *m, entered: make(chan struct{}, 4), release: make(chan struct{})}
			s.o.Manager = sm
			read := func() chan struct{} {
				d := make(chan struct{})
				go func() {
					s.updateAlerts(*cfg)
					s.updateStatus(ctID, map[string]any{})
					close(d)
				}()
				return d
			}
			select {
			case <-read():
			case <-time.After(5 * time.Second):
				t.Fatal("control: the reads did not answer with no check running")
			}
			done := make(chan struct{})
			go func() { s.CheckUpdates(context.Background(), *cfg, c); close(done) }()
			select {
			case <-sm.entered:
			case <-time.After(5 * time.Second):
				t.Fatal("the check never asked the registry")
			}
			select {
			case <-read():
			case <-time.After(2 * time.Second):
				t.Fatal("the status reads waited for the registry")
			}
			// auto pulls after the resolve: let both through.
			go func() {
				for {
					select {
					case <-sm.entered:
					case <-done:
						return
					}
				}
			}()
			close(sm.release)
			<-done
		})
	}
}

// A reboot, or a clock that steps forward, that outlasts what is left of the health wait does not revert
// an update that was healthy: the wait is counted again from the first tick after the restart, and the digest is not
// refused. The control: a container that has failed outright is still reverted at once after the same restart.
func TestAutoHealthWaitLongerThanARebootDoesNotRevert(t *testing.T) {
	for _, state := range []string{"starting", "failed"} {
		s, m, c, cfg, now, file := keptSetup(t)
		m.digest = newDigest
		s.CheckUpdates(context.Background(), *cfg, c)
		s2 := restart(s, file)
		*now = now.Add(3 * time.Hour) // the box was down, or the clock stepped
		health := "starting"
		if state == "failed" {
			health = ""
		}
		m.statuses = []ctl.Status{{ID: ctID, State: map[string]string{"starting": "running", "failed": "failed"}[state], Health: health, Digest: newDigest}}
		s2.CheckUpdates(context.Background(), *cfg, c)
		if state == "starting" {
			if len(c.commits) != 1 || len(s2.up.refused[ctID]) != 0 {
				t.Errorf("a healthy-so-far update was reverted or its digest refused: %v %v", c.commits, s2.up.refused)
			}
			// It is reverted when the restarted wait runs out and it is still not healthy.
			*now = now.Add(6 * time.Minute)
			s2.CheckUpdates(context.Background(), *cfg, c)
			if len(c.commits) != 2 {
				t.Errorf("no revert at the end of the restarted wait: %v", c.commits)
			}
		} else if len(c.commits) != 2 {
			t.Errorf("control: a failed container was not reverted: %v", c.commits)
		}
	}
}

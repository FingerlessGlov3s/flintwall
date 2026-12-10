package update

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flintwall.org/flintwall/internal/update/bootenv"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/ha/update"
	"flintwall.org/flintwall/internal/recon"
	"flintwall.org/flintwall/internal/testbox"
	"flintwall.org/flintwall/internal/update/box"
)

// inproc is the pair's channel between two subsystems in one process: the file goes to the peer's
// Held and Accept, the install and revert to the peer's Install and Revert, as the replicator's
// messages would. The peer's heartbeat says it runs the new release once its box has rebooted.
type inproc struct {
	peer     *Subsystem
	peerEnv  *offEnv
	mu       sync.Mutex
	calls    []string
	peerVer  string
	newVer   string
	sendErr  error
	standbyN int
	// lose drops the peer's answer to the install, as a reboot taking the link down does: the call
	// waits until it's cancelled.
	lose bool
	// revert makes the peer's heartbeat say, from its install on, that its update went back by itself.
	revert bool
}

func (l *inproc) note(s string) { l.mu.Lock(); l.calls = append(l.calls, s); l.mu.Unlock() }

func (l *inproc) SendFile(ctx context.Context, name string, size int64, sha string, rate int64, open func(int64) (io.ReadCloser, error)) error {
	l.note("send")
	if l.sendErr != nil {
		return l.sendErr
	}
	held, err := l.peer.Held(name, size, sha)
	if err != nil {
		return err
	}
	rc, err := open(held)
	if err != nil {
		return err
	}
	defer rc.Close()
	return l.peer.Accept(name, size, sha, held, rc)
}

func (l *inproc) PeerInstall(ctx context.Context, name, sha, version, by string, acks []string) ([]string, error) {
	l.note("peer-install " + by)
	rows, err := l.peer.Install(ctx, name, sha, version, by, acks)
	if l.lose {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return rows, err
}

func (l *inproc) PeerRevert(ctx context.Context, by string) error {
	l.note("peer-revert")
	return l.peer.Revert(ctx, by)
}

func (l *inproc) PeerRunning() (string, string, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	v := l.peerVer
	if l.peerEnv.s.rebooted > 0 {
		v = l.newVer
	}
	if l.revert && l.peerEnv.s.rebooted > 0 {
		return l.peerVer, "reverted", true
	}
	return v, "idle", true
}

type fakeHA struct {
	notReady      string
	peerActiveBad bool
	selfNotActive bool
}

func (f *fakeHA) Ready() error {
	if f.notReady != "" {
		return errors.New(f.notReady)
	}
	return nil
}
func (f *fakeHA) PeerStandbySynced() bool { return true }
func (f *fakeHA) PeerActiveHealthy() bool { return !f.peerActiveBad }
func (f *fakeHA) SelfActive() bool        { return !f.selfNotActive }

// pairRig is two boxes: the one update-pair runs on, with a mirror to fetch from, and its peer.
type pairRig struct {
	a, b   *dlEnv
	pe     *offEnv
	link   *inproc
	ha     *fakeHA
	driver *PairDriver
	mirror *fileMirrorT
	acts   []string
	mu     sync.Mutex
	// noTimer makes this box report no proved timer, and acked what it has acknowledged once.
	noTimer bool
	acked   []string
}

func newPairRig(t *testing.T) *pairRig {
	r := &pairRig{ha: &fakeHA{}}
	was := selfRebootWatch
	selfRebootWatch = 1500 * time.Millisecond
	t.Cleanup(func() { selfRebootWatch = was })
	r.a = newDLEnv(t)
	r.a.sub.o.Exec = wrapExec(r.a.fw.exec, func(a []string) ([]byte, []byte, error, bool) {
		if a[0] == "verify" {
			return []byte(`{"signer":"ABC (project)","preflight":[]}`), nil, nil, true
		}
		return nil, nil, nil, false
	})
	r.a.fw.extra = func(s *box.Status) {
		if !r.noTimer {
			s.Watchdog = "i6300esb"
		}
		s.Acked = r.acked
	}
	r.pe = newOffEnv(t)
	r.mirror = fileMirror(t, "tcp4", "127.0.0.1:0", r.a.fwKey, "1.1.0", releaseBody())
	r.a.offered(r.mirror)
	r.pe.sub.o.PairEnv = func() *recon.ActionEnv { ae := r.pe.ae(); ae.User = ByPair; return ae }
	// The peer's fw-update lists a committed older version, to revert to.
	r.link = &inproc{peer: r.pe.sub, peerEnv: r.pe, peerVer: "1.0.0", newVer: "1.1.0"}
	env := func() *recon.ActionEnv {
		ae := r.a.ae()
		ae.User = ByPair
		ae.RunAction = func(_ context.Context, path, sel, name string, args map[string]any) (map[string]any, error) {
			r.mu.Lock()
			r.acts = append(r.acts, path+" "+name)
			r.mu.Unlock()
			return nil, nil
		}
		return ae
	}
	r.driver = r.a.sub.NewPairDriver(env, r.link, r.ha)
	return r
}

func (r *pairRig) run(t *testing.T) update.State {
	t.Helper()
	// A clock the runner's own waits move, so a soak of a few seconds passes at once.
	var cmu sync.Mutex
	now := r.a.sub.o.Now()
	runner := &update.Runner{D: r.driver, Poll: time.Second, ReadyWithin: time.Minute,
		Now: func() time.Time { cmu.Lock(); defer cmu.Unlock(); return now },
		Sleep: func(ctx context.Context, d time.Duration) {
			cmu.Lock()
			now = now.Add(d)
			cmu.Unlock()
			time.Sleep(time.Millisecond)
		}}
	if err := runner.Start(context.Background(), "alice", 5*time.Second); err != nil {
		t.Fatal(err)
	}
	runner.Wait()
	return runner.Status()
}

// The whole procedure on two real subsystems: the standby is updated first from a file this box fetched
// and sent, with the peer's own preflight and no countdown; the failover comes after it; this box is
// updated last. Nothing the peer runs trusts this box's verification.
func TestUpdatePairEndToEnd(t *testing.T) {
	r := newPairRig(t)
	st := r.run(t)
	// The update ends in this box's own reboot, so it is still running at update-self, commits frozen, with
	// every step before it done and none failed; the box's next start finishes the record.
	if !st.Running || st.Step != update.StepUpdateSelf || !st.Frozen || st.Result != "" {
		t.Fatalf("%+v", st)
	}
	for _, s := range st.Steps {
		if s.Error != "" {
			t.Fatalf("%s failed: %s", s.Step, s.Error)
		}
	}
	want := "flintwall-1.1.0-x86_64.fwi"
	got, err := os.ReadFile(filepath.Join(r.pe.sub.o.Staging, want))
	if err != nil || !bytes.Equal(got, r.mirror.body) {
		t.Fatalf("the peer's copy: %d bytes, %v", len(got), err)
	}
	if r.pe.s.rebooted != 1 {
		t.Errorf("the peer rebooted %d times", r.pe.s.rebooted)
	}
	pi := strings.Join(r.pe.fw.called("install")[0], " ")
	for _, w := range []string{"-how pair", "-expect-sha256 " + r.mirror.sha, "-by " + ByPair} {
		if !strings.Contains(pi, w) {
			t.Errorf("the peer's install was %q, without %q", pi, w)
		}
	}
	// The failover is asked for after the peer's install and before this box's own.
	r.mu.Lock()
	acts := append([]string(nil), r.acts...)
	r.mu.Unlock()
	if len(acts) != 1 || acts[0] != "/system/ha failover" {
		t.Errorf("HA actions %v", acts)
	}
	r.a.wait()
	r.pe.wait()
	if r.a.s.rebooted != 1 {
		t.Errorf("this box rebooted %d times", r.a.s.rebooted)
	}
	// One preflight check before anything was sent, then the one install.
	var checks, installs int
	for _, c := range r.a.fw.called("install") {
		if slices.Contains(c, "-check") {
			checks++
		} else {
			installs++
		}
	}
	if checks != 1 || installs != 1 {
		t.Errorf("this box ran %d preflight checks and %d installs, want 1 and 1", checks, installs)
	}
	if h := r.a.sub.Hold(); h == "" && r.a.state() != StRebooting {
		t.Errorf("this box is %s, with no hold", r.a.state())
	}
	if strings.Join(r.link.calls, ",") != "send,peer-install "+ByPair {
		t.Errorf("the channel saw %v", r.link.calls)
	}
}

// A peer whose preflight fails stops the procedure before the failover; the control is the run above.
func TestUpdatePairStopsOnThePeersPreflight(t *testing.T) {
	r := newPairRig(t)
	r.pe.s.failInstall = "E-UPDATE-PREFLIGHT: space: the ESP has 10 MiB free and a trial needs 64"
	st := r.run(t)
	if !strings.Contains(st.Result, "failed") || !strings.Contains(st.Result, "update-peer") || !strings.Contains(st.Result, "the ESP has 10 MiB free") {
		t.Fatalf("%+v", st)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.acts) != 0 || r.a.s.rebooted != 0 || r.pe.s.rebooted != 0 {
		t.Errorf("went on after a failed preflight: %v, reboots %d and %d", r.acts, r.a.s.rebooted, r.pe.s.rebooted)
	}
	if h := r.a.sub.Hold(); h != "" {
		t.Errorf("this box is held: %s", h)
	}
}

// A soak that fails fails back and reverts the peer; this box is not updated.
func TestUpdatePairRevertsThePeerAfterAFailedSoak(t *testing.T) {
	r := newPairRig(t)
	r.ha.peerActiveBad = true
	r.pe.s.envs = nil // the peer's fw-update lists a version to go back to
	r.pe.s.mu.Lock()
	r.pe.s.envs = append(r.pe.s.envs, bootenvBE("fw-1.0.0", "1.0.0", true, "committed"), bootenvBE("fw-0.9.0", "0.9.0", false, "committed"))
	r.pe.s.mu.Unlock()
	st := r.run(t)
	if !strings.Contains(st.Result, "soak") && !strings.Contains(st.Result, "fail") {
		t.Fatalf("%+v", st)
	}
	r.mu.Lock()
	acts := strings.Join(r.acts, ",")
	r.mu.Unlock()
	if acts != "/system/ha failover,/system/ha clear-failover" {
		t.Errorf("HA actions %v", acts)
	}
	if !strings.Contains(strings.Join(r.link.calls, ","), "peer-revert") {
		t.Errorf("the peer was not reverted: %v", r.link.calls)
	}
	if r.a.s.rebooted != 0 {
		t.Error("this box was updated after a failed soak")
	}
}

func TestUpdatePairRefusals(t *testing.T) {
	// HA not ready.
	r := newPairRig(t)
	r.ha.notReady = "the peer is not the standby"
	st := r.run(t)
	if !strings.Contains(st.Result, "precheck") || !strings.Contains(st.Result, "the peer is not the standby") {
		t.Fatalf("%+v", st)
	}
	// This box has an update armed.
	r2 := newPairRig(t)
	r2.a.stage("flintwall-1.1.0-x86_64.fwi")
	r2.a.sub.o.Pair = nil
	if _, err := r2.a.action("install", map[string]any{"file": "flintwall-1.1.0-x86_64.fwi", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	r2.a.wait()
	if err := r2.driver.Precheck(context.Background()); err == nil || !strings.Contains(err.Error(), "prepared here") {
		t.Errorf("with an update prepared: %v", err)
	}
	// Nothing to update to.
	r3 := newPairRig(t)
	r3.a.fw.extra = nil
	r3.a.sub.mu.Lock()
	r3.a.sub.snap.St = nil
	r3.a.sub.mu.Unlock()
	if _, err := r3.driver.Fetch(context.Background()); err == nil {
		t.Error("a fetch with no check")
	}
	// The channel fails while sending: the procedure ends at send with the reason.
	r4 := newPairRig(t)
	r4.link.sendErr = errors.New("the link to the peer is down")
	st = r4.run(t)
	if !strings.Contains(st.Result, "send") || !strings.Contains(st.Result, "link to the peer is down") {
		t.Errorf("%+v", st)
	}
	// The peer given a file whose hash is not the sender's is not given it.
	r5 := newPairRig(t)
	if _, err := r5.driver.Fetch(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := r5.driver.Send(context.Background(), update.Image{Version: "1.1.0", Digest: strings.Repeat("0", 64)}); err == nil {
		t.Error("an image that is not the fetched one was sent")
	}
	_ = testbox.F{}
}

// The peer's side alone: a file at the wrong offset, or whose hash is wrong, is not staged; one that is
// whole and right is, with its record; a name that could leave staging is refused.
func TestPeerAcceptsOnlyTheRightFile(t *testing.T) {
	o := newOffEnv(t)
	body := releaseBody()
	sum := sha256Sum(body)
	if _, err := o.sub.Held("../x.fwi", int64(len(body)), sum); err == nil {
		t.Error("a path in the name")
	}
	if _, err := o.sub.Held("r.fwi", int64(len(body)), "nothex"); err == nil {
		t.Error("a hash that is not one")
	}
	if n, err := o.sub.Held("r.fwi", int64(len(body)), sum); err != nil || n != 0 {
		t.Fatal(n, err)
	}
	// Wrong bytes: not staged, and the partial is gone.
	bad := append([]byte(nil), body...)
	bad[10] ^= 1
	if err := o.sub.Accept("r.fwi", int64(len(bad)), sum, 0, bytes.NewReader(bad)); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(o.sub.o.Staging, "r.fwi")); err == nil {
		t.Error("wrong bytes were staged")
	}
	// A broken transfer keeps the partial, and the next Held says how much, and resumes.
	err := o.sub.Accept("r.fwi", int64(len(body)), sum, 0, io.LimitReader(bytes.NewReader(body), 5000))
	if err == nil {
		t.Fatal("a short transfer passed")
	}
	if n, _ := o.sub.Held("r.fwi", int64(len(body)), sum); n != 5000 {
		t.Fatalf("held %d", n)
	}
	if err := o.sub.Accept("r.fwi", int64(len(body)), sum, 5000, bytes.NewReader(body[5000:])); err != nil {
		t.Fatalf("the resume: %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(o.sub.o.Staging, "r.fwi")); !bytes.Equal(got, body) {
		t.Error("not staged whole")
	}
	// The wrong offset is refused and the partial dropped.
	o.sub.Accept("q.fwi", int64(len(body)), sum, 0, io.LimitReader(bytes.NewReader(body), 100))
	if err := o.sub.Accept("q.fwi", int64(len(body)), sum, 50, bytes.NewReader(body[50:])); err == nil {
		t.Error("a chunk at the wrong offset was taken")
	}
	// Too many bytes are refused, not truncated into a pass.
	long := append(append([]byte(nil), body...), 1, 2, 3)
	if err := o.sub.Accept("l.fwi", int64(len(body)), sum, 0, bytes.NewReader(long)); err == nil {
		t.Error("a file longer than it said was taken")
	}
	// No file is taken while an update is in progress here.
	if _, err := o.action("install", map[string]any{"file": "r.fwi", "prepare": true}); err != nil {
		t.Fatal(err)
	}
	o.wait()
	if _, err := o.sub.Held("z.fwi", 10, sum); err == nil || !strings.Contains(err.Error(), "takes no file now") {
		t.Errorf("%v", err)
	}
}

func sha256Sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func bootenvBE(name, version string, running bool, state string) bootenv.BE {
	return bootenv.BE{Name: name, Version: version, Running: running, State: state, Installed: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(len(version)) * time.Hour)}
}

// The peer is ready when it runs the new release and not before: a peer that has not rebooted yet still
// runs the old one.
func TestPairPeerReadyOnlyOnTheNewRelease(t *testing.T) {
	r := newPairRig(t)
	img := update.Image{Version: "1.1.0"}
	if ok, err := r.driver.PeerReady(context.Background(), img); ok || err != nil {
		t.Fatalf("before the peer rebooted: %v %v", ok, err)
	}
	r.pe.s.mu.Lock()
	r.pe.s.rebooted = 1
	r.pe.s.mu.Unlock()
	if ok, err := r.driver.PeerReady(context.Background(), img); !ok || err != nil {
		t.Fatalf("after: %v %v", ok, err)
	}
	if ok, _ := r.driver.PeerReady(context.Background(), update.Image{Version: "9.9.9"}); ok {
		t.Error("a peer running another release was ready")
	}
}

// The peer's answer to its install is lost as it reboots, and the update-peer step ends on the peer's
// heartbeat instead (A-1707): it used to wait out the request's 45 minutes with the peer already back
// on the new release (OS test 47). The procedure goes on to the failover and this box's own install.
func TestUpdatePairGoesOnWhenThePeersAnswerIsLost(t *testing.T) {
	r := newPairRig(t)
	r.link.lose = true
	done := make(chan update.State, 1)
	go func() { done <- r.run(t) }()
	var st update.State
	select {
	case st = <-done:
	case <-time.After(30 * time.Second):
		t.Fatal("update-peer is still waiting for an answer the peer can't give")
	}
	if st.Step != update.StepUpdateSelf || st.Result != "" {
		t.Fatalf("%+v", st)
	}
	r.a.wait()
	r.pe.wait()
}

// The version before may be the one the installer made, whose boot environment has no state: it is as
// good as committed (bootenv's own rule), and the peer goes back to it. A box's first update after its
// install could not be rolled back before (OS test 47's eighth run: "there is no committed version
// before this one to go back to", A-1708).
func TestUpdatePairRevertsThePeerToTheInstalledVersion(t *testing.T) {
	r := newPairRig(t)
	r.ha.peerActiveBad = true
	r.pe.s.mu.Lock()
	r.pe.s.envs = []bootenv.BE{bootenvBE("fw-1.1.0", "1.1.0", true, "committed"), bootenvBE("fw-1.0.0", "1.0.0", false, "")}
	r.pe.s.mu.Unlock()
	st := r.run(t)
	// The rig's peer is still armed from its install, so its revert stops at the next guard; what this
	// reads is that the installed version was found to go back to.
	if strings.Contains(st.Result, "no committed version") || !strings.Contains(strings.Join(r.link.calls, ","), "peer-revert") {
		t.Fatalf("the installed version wasn't taken as the one to go back to: %+v", st.Result)
	}
}

// A box with no proved timer says so at the precheck, before commits are frozen, naming the
// acknowledgement; with it given to update-pair, or kept from an earlier install, the update goes on,
// and both boxes' installs carry it (UPD-PAIR-ACK-1). Controls: a box with a proved timer needs none.
func TestUpdatePairNamesTheAcknowledgementItNeeds(t *testing.T) {
	r := newPairRig(t)
	r.noTimer = true
	st := r.run(t)
	if st.Step != update.StepPrecheck || st.Frozen || !strings.Contains(st.Result, "ack=no-watchdog") {
		t.Fatalf("with no timer and no acknowledgement: %+v", st)
	}
	if len(r.pe.fw.called("install")) != 0 || len(r.link.calls) != 0 {
		t.Errorf("something was sent before the precheck passed: %v", r.link.calls)
	}
	// Given to update-pair: both installs carry it.
	r2 := newPairRig(t)
	r2.noTimer = true
	r2.driver.SetAcks([]string{"no-watchdog", "pair", "not-an-ack", "no-watchdog"})
	st = r2.run(t)
	if st.Step != update.StepUpdateSelf {
		t.Fatalf("with the acknowledgement given: %+v", st)
	}
	for who, calls := range map[string][][]string{"the peer": r2.pe.fw.called("install"), "this box": r2.a.fw.called("install")} {
		if len(calls) == 0 {
			t.Fatalf("%s ran no install", who)
		}
		if line := strings.Join(calls[0], " "); strings.Count(line, "-ack no-watchdog") != 1 || strings.Contains(line, "not-an-ack") || strings.Contains(line, "-ack pair") {
			t.Errorf("%s's install was %q", who, line)
		}
	}
	// Kept from an earlier install on this box.
	r3 := newPairRig(t)
	r3.noTimer, r3.acked = true, []string{"no-watchdog"}
	if st := r3.run(t); st.Step != update.StepUpdateSelf {
		t.Errorf("acknowledged once before: %+v", st)
	}
	// Control: a proved timer needs nothing, and no acknowledgement is sent.
	r4 := newPairRig(t)
	if st := r4.run(t); st.Step != update.StepUpdateSelf {
		t.Fatalf("%+v", st)
	}
	if line := strings.Join(r4.pe.fw.called("install")[0], " "); strings.Contains(line, "-ack") {
		t.Errorf("an acknowledgement nobody asked for: %q", line)
	}
}

// A peer whose trial went back by itself says so in its heartbeat, and update-pair stops at peer-ready with
// that, instead of waiting out ReadyWithin with commits frozen on both boxes (OS test 47's revert section,
// which waited 30 minutes). Control: the same peer that does come back on the new release goes on.
func TestUpdatePairStopsWhenThePeerRevertedItself(t *testing.T) {
	r := newPairRig(t)
	r.link.revert = true
	st := r.run(t)
	if st.Running || st.Frozen || st.Step != update.StepPeerReady || !strings.Contains(st.Result, "reverted by the peer") || !strings.Contains(st.Result, "1.0.0") {
		t.Fatalf("%+v", st)
	}
	for _, a := range r.link.calls {
		if a == "peer-revert" {
			t.Errorf("a revert was asked of a peer that already had gone back: %v", r.link.calls)
		}
	}
	r.a.wait()
	r.pe.wait()
	r2 := newPairRig(t)
	if st := r2.run(t); st.Step != update.StepUpdateSelf || st.Result != "" {
		t.Errorf("control: a peer that comes back on the new release: %+v", st)
	}
}

// This box's own preflight runs before anything is sent or the peer is touched, so a refusal
// here costs nothing. The control is the end to end run above, where the same check passes.
func TestUpdatePairChecksThisBoxsOwnPreflightFirst(t *testing.T) {
	r := newPairRig(t)
	r.a.s.failCheck = "E-UPDATE-PREFLIGHT: pool: the pool is degraded"
	st := r.run(t)
	if st.Running || st.Frozen || !strings.Contains(st.Result, "failed at fetch") || !strings.Contains(st.Result, "the pool is degraded") {
		t.Fatalf("%+v", st)
	}
	if len(r.link.calls) != 0 || r.pe.s.rebooted != 0 || len(r.a.fw.called("install")) != 1 {
		t.Errorf("went on after this box's preflight refused: channel %v, peer reboots %d", r.link.calls, r.pe.s.rebooted)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.acts) != 0 {
		t.Errorf("the failover ran: %v", r.acts)
	}
}

// A reboot that cannot be started ends update-pair with its reason and lifts the freeze, so a
// new update-pair is not refused as already running. The control is the end to end run, where the reboot
// starts and the run stays at update-self for the reboot to end.
func TestUpdatePairEndsWhenThisBoxCannotReboot(t *testing.T) {
	r := newPairRig(t)
	r.a.s.failReboot = "no reboot for you"
	st := r.run(t)
	if st.Running || st.Frozen {
		t.Fatalf("still running or frozen: %+v", st)
	}
	if !strings.Contains(st.Result, "update-self") || !strings.Contains(st.Result, "no reboot for you") || !strings.Contains(st.Result, "mixed versions") {
		t.Errorf("the result says: %q", st.Result)
	}
}

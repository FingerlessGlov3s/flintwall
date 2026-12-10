package update

import (
	"os"
	"path/filepath"
	"sync/atomic"

	"context"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/update/sign"

	"flintwall.org/flintwall/internal/ha/update"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/box"
	"testing"
)

// The pair driver's Version is asked at the core's start, before the subsystem has read
// fw-update's status once. It reads it itself, so a pair update that worked is not recorded as one
// that didn't hold. The control reads the same version after one refresh.
func TestPairDriverVersionReadsStatusItself(t *testing.T) {
	r := newPairRig(t)
	r.a.sub.mu.Lock()
	r.a.sub.snap = snapshot{}
	r.a.sub.mu.Unlock()
	if got := r.driver.Version(); got != "1.0.0" {
		t.Errorf("Version before any status read = %q", got)
	}
	r.a.sub.refreshStatus(t.Context())
	if got := r.driver.Version(); got != "1.0.0" {
		t.Errorf("control: Version after a read = %q", got)
	}
}

// Offers kept from an earlier check are not installed from once the index they came from has
// expired, whatever code the last check ended with (a fetch that failed). update-pair asks the same
// question install version= does. The control in each is the same call with an index that has not expired.
func TestKeptOffersOfAnExpiredIndexAreNotInstalledFrom(t *testing.T) {
	r := newPairRig(t)
	ctx := t.Context()
	expiredIdx := func(expired bool) {
		r.a.fw.extra = func(s *box.Status) {
			s.Watchdog = "i6300esb"
			exp := r.a.sub.o.Now().Add(24 * time.Hour)
			if expired {
				exp = r.a.sub.o.Now().Add(-24 * time.Hour)
			}
			s.Index = &box.IndexState{Version: 3, Expires: exp, Expired: expired}
		}
		r.a.sub.refreshStatus(ctx)
	}
	expiredIdx(true)
	if _, err := r.driver.Fetch(ctx); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("update-pair fetched from an expired index's offers: %v", err)
	}
	if _, err := r.a.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Errorf("install version= went ahead on an expired index's offers: %v", err)
	}
	expiredIdx(false)
	if _, err := r.driver.Fetch(ctx); err != nil {
		t.Errorf("control: update-pair with an index that has not expired: %v", err)
	}
}

// A peer that already runs the release says nothing by saying so. update-pair refuses a pair on
// mixed versions at its precheck, and the install step does not take such a heartbeat for the install
// done. The controls: a peer on this box's own release passes the precheck, and one that changes to the
// release during the wait ends the step.
func TestUpdatePairWithAPeerAlreadyOnTheRelease(t *testing.T) {
	r := newPairRig(t)
	ctx := t.Context()
	r.link.peerVer = "1.1.0"
	if err := r.driver.Precheck(ctx); err == nil || !strings.Contains(err.Error(), "mixed versions") {
		t.Errorf("precheck with the peer on another release: %v", err)
	}
	r.link.peerVer = "1.0.0"
	if err := r.driver.Precheck(ctx); err != nil {
		t.Errorf("control: precheck with the peer on this box's release: %v", err)
	}

	was := peerPoll
	peerPoll = 20 * time.Millisecond
	defer func() { peerPoll = was }()
	img := update.Image{Version: "1.1.0"}
	// The peer already runs it, and its answer to an install never comes.
	r.link.peerVer, r.link.lose = "1.1.0", true
	cctx, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	if err := r.driver.UpdatePeer(cctx, img); err == nil {
		t.Error("the step ended on a heartbeat that said nothing had changed")
	}
	// Control: the peer runs the old release and comes back on the new one.
	r.link.peerVer = "1.0.0"
	go func() {
		time.Sleep(150 * time.Millisecond)
		r.pe.s.mu.Lock()
		r.pe.s.rebooted = 1
		r.pe.s.mu.Unlock()
	}()
	cctx2, cancel2 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel2()
	if err := r.driver.UpdatePeer(cctx2, img); err != nil {
		t.Errorf("control: %v", err)
	}
}

// A verify is one at a time for each kind, and what fw-update does for it does not end with the
// request that asked. The controls: the first run finishes, and a run after it goes ahead.
func TestVerifyTakesOneSlotAndOutlivesTheRequest(t *testing.T) {
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	a := actor(commit.PermRead)
	os.WriteFile(filepath.Join(e.fw.u.P.Staging, "good.fwi"), []byte("x"), 0o600)
	started, release := make(chan struct{}, 4), make(chan struct{})
	var cancelledDuring atomic.Bool
	var firstFile atomic.Int32 // only the first run waits
	e.sub.o.Exec = func(ctx context.Context, _ string, args ...string) ([]byte, []byte, error) {
		if args[0] == "verify" {
			started <- struct{}{}
			if firstFile.Add(1) == 1 {
				<-release
				cancelledDuring.Store(ctx.Err() != nil)
			}
		}
		return []byte(`{"signer":"ABC (image)","preflight":[]}`), nil, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := e.box.Engine.RunAction(ctx, a, system.UpdatePath, "", "verify", map[string]any{"file": "good.fwi"})
		done <- err
	}()
	<-started
	if _, err := run(e, a, "verify", map[string]any{"file": "good.fwi"}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("a second verify of a file while one runs: %v", err)
	}
	cancel() // the client goes away
	close(release)
	if err := <-done; err != nil {
		t.Errorf("the first verify: %v", err)
	}
	if cancelledDuring.Load() {
		t.Error("fw-update's context ended with the request")
	}
	// Control: the slot is free again.
	release2 := make(chan struct{})
	close(release2)
	e.sub.o.Exec = func(context.Context, string, ...string) ([]byte, []byte, error) {
		return []byte(`{"signer":"ABC (image)","preflight":[]}`), nil, nil
	}
	if _, err := run(e, a, "verify", map[string]any{"file": "good.fwi"}); err != nil {
		t.Errorf("control: %v", err)
	}
}

// The same slot for a verify of the running version: a second one while it runs is refused, and a verify
// of a staged file, which has a slot of its own, is not held up by it.
func TestVerifyOfTheRunningVersionTakesOneSlot(t *testing.T) {
	var first atomic.Int32 // only the first run waits, so a slot that fails to hold shows as a failure, not a hang
	k, _ := sign.Generate()
	e := newEnv(t, k, "")
	a := actor(commit.PermRead, commit.PermUpdate)
	os.WriteFile(filepath.Join(e.fw.u.P.Staging, "good.fwi"), []byte("x"), 0o600)
	started, release := make(chan struct{}, 4), make(chan struct{})
	e.sub.o.Exec = func(ctx context.Context, _ string, args ...string) ([]byte, []byte, error) {
		if args[0] == "verify-be" {
			started <- struct{}{}
			if first.Add(1) == 1 {
				<-release
			}
			return []byte(`{"be":"fw-1.0.0","deep":true,"listed":1,"problems":[]}`), nil, nil
		}
		return []byte(`{"signer":"ABC (image)","preflight":[]}`), nil, nil
	}
	done := make(chan error, 1)
	go func() { _, err := run(e, a, "verify", map[string]any{"deep": true}); done <- err }()
	<-started
	if _, err := run(e, a, "verify", map[string]any{"deep": true}); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Errorf("a second deep verify while one runs: %v", err)
	}
	if _, err := run(e, a, "verify", map[string]any{"file": "good.fwi"}); err != nil {
		t.Errorf("a file verify was held up by the root one: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Errorf("the first: %v", err)
	}
}

// Kept offers whose index is missing or damaged are not installed from either: the expiry the
// freeze protection needs can't be asked. Controls: the same offers with a readable, current index.
func TestKeptOffersWithNoReadableIndexAreNotInstalledFrom(t *testing.T) {
	r := newPairRig(t)
	ctx := t.Context()
	set := func(idx *box.IndexState, why string) {
		r.a.fw.extra = func(s *box.Status) {
			s.Watchdog = "i6300esb"
			s.Index, s.IndexError = idx, why
		}
		r.a.sub.refreshStatus(ctx)
	}
	set(nil, "the kept index can't be read: unexpected end of JSON input")
	if _, err := r.driver.Fetch(ctx); err == nil || !strings.Contains(err.Error(), "can't be read") {
		t.Errorf("update-pair fetched from offers with no readable index: %v", err)
	}
	if _, err := r.a.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err == nil || !strings.Contains(err.Error(), "can't be read") {
		t.Errorf("install version= went ahead on offers with no readable index: %v", err)
	}
	// The index missing outright says so too.
	set(nil, "")
	if _, err := r.a.action("install", map[string]any{"version": "1.1.0", "prepare": true}); err == nil || !strings.Contains(err.Error(), "not on this box") {
		t.Errorf("no index at all: %v", err)
	}
	set(&box.IndexState{Version: 3, Expires: r.a.sub.o.Now().Add(24 * time.Hour)}, "")
	if _, err := r.driver.Fetch(ctx); err != nil {
		t.Errorf("control: a readable, current index: %v", err)
	}
}

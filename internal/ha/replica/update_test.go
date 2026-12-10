package replica

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeUpdater is the peer's update side.
type fakeUpdater struct {
	mu        sync.Mutex
	held      map[string][]byte
	holdAt    int64 // Held reports this many bytes already there
	acceptErr error
	installs  []string
	installOK []string // rows
	installEr error
	reverts   int
	revertEr  error
	gotOffset int64
}

func (f *fakeUpdater) Held(name string, size int64, sha string) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.holdAt, nil
}

func (f *fakeUpdater) Accept(name string, size int64, sha string, offset int64, r io.Reader) error {
	b, err := io.ReadAll(r)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gotOffset = offset
	if err != nil {
		return err
	}
	if f.acceptErr != nil {
		return f.acceptErr
	}
	if f.held == nil {
		f.held = map[string][]byte{}
	}
	f.held[name] = append(f.held[name][:min(int(offset), len(f.held[name]))], b...)
	sum := sha256.Sum256(f.held[name])
	if hex.EncodeToString(sum[:]) != sha || int64(len(f.held[name])) != size {
		return errors.New("the file's SHA-256 is not the one it was sent with")
	}
	return nil
}

func (f *fakeUpdater) Install(ctx context.Context, name, sha, version, by string, acks []string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.installs = append(f.installs, strings.Join([]string{name, sha, version, by}, "|"))
	return f.installOK, f.installEr
}

func (f *fakeUpdater) Revert(ctx context.Context, by string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reverts++
	return f.revertEr
}

func payloadBytes(n int) ([]byte, string) {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i*31 + i/7)
	}
	s := sha256.Sum256(b)
	return b, hex.EncodeToString(s[:])
}

func opener(b []byte) func(int64) (io.ReadCloser, error) {
	return func(off int64) (io.ReadCloser, error) {
		// An offset outside the file is the sender's bug to show as an error, not a panic here.
		if off < 0 || off > int64(len(b)) {
			return nil, errors.New("opened outside the file")
		}
		return io.NopCloser(bytes.NewReader(b[off:])), nil
	}
}

func updatePair(t *testing.T, fa, fb PeerUpdater, pinB func(a, b *Identity) string) *pair {
	t.Helper()
	pairUpdater = [2]PeerUpdater{fa, fb}
	p := newPair(t, good, pinB)
	pairUpdater = [2]PeerUpdater{}
	return p
}

// The release file goes to the peer over a second TLS connection, whole, and is checked against its
// hash there; the heartbeat stays up on the first while it goes.
func TestSendFileAndHeartbeatsContinue(t *testing.T) {
	fb := &fakeUpdater{}
	p := updatePair(t, nil, fb, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	body, sha := payloadBytes(3 << 20)
	var sawDown bool
	done := make(chan error, 1)
	go func() {
		// 3 MiB at 16 Mbit/s is a second and a half: the heartbeat is read all through it.
		done <- p.ra.SendFile(context.Background(), "flintwall-1.1.0-x86_64.fwi", int64(len(body)), sha, 16_000_000, opener(body))
	}()
loop:
	for {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
			break loop
		case <-time.After(100 * time.Millisecond):
			if !p.rb.Peer().Reachable {
				sawDown = true
			}
		}
	}
	if sawDown {
		t.Error("the heartbeat dropped while the file was sent")
	}
	if got := fb.held["flintwall-1.1.0-x86_64.fwi"]; !bytes.Equal(got, body) {
		t.Fatalf("the peer holds %d bytes", len(got))
	}
}

func TestSendFileResumesFromWhatThePeerHolds(t *testing.T) {
	fb := &fakeUpdater{holdAt: 100_000}
	body, sha := payloadBytes(300_000)
	fb.held = map[string][]byte{"r.fwi": body[:100_000]}
	p := updatePair(t, nil, fb, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable })
	var openedAt int64 = -1
	err := p.ra.SendFile(context.Background(), "r.fwi", int64(len(body)), sha, 0, func(off int64) (io.ReadCloser, error) {
		openedAt = off
		return io.NopCloser(bytes.NewReader(body[off:])), nil
	})
	if err != nil || openedAt != 100_000 || fb.gotOffset != 100_000 || !bytes.Equal(fb.held["r.fwi"], body) {
		t.Fatalf("%v opened at %d, accepted from %d", err, openedAt, fb.gotOffset)
	}
}

func TestSendFileRefusals(t *testing.T) {
	body, sha := payloadBytes(50_000)
	// The peer has no updater: it takes no files.
	p := updatePair(t, nil, nil, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable })
	if err := p.ra.SendFile(context.Background(), "r.fwi", int64(len(body)), sha, 0, opener(body)); err == nil || !strings.Contains(err.Error(), "takes no update files") {
		t.Errorf("a box with no updater: %v", err)
	}
	// A file over the quota is refused before a byte is sent.
	q := updatePair(t, nil, &fakeUpdater{}, goodA)
	eventually(t, "connected", func() bool { return q.ra.Peer().Reachable })
	opened := false
	err := q.ra.SendFile(context.Background(), "big.fwi", maxUpdateFile+1, sha, 0, func(int64) (io.ReadCloser, error) {
		opened = true
		return io.NopCloser(bytes.NewReader(nil)), nil
	})
	if err == nil || !strings.Contains(err.Error(), "outside 1 to") || opened {
		t.Errorf("an oversize file: %v (opened %v)", err, opened)
	}
	// The wrong bytes (a hash that is not the file's) are not taken: the peer says so.
	if err := q.ra.SendFile(context.Background(), "r.fwi", int64(len(body)), strings.Repeat("0", 64), 0, opener(body)); err == nil || !strings.Contains(err.Error(), "did not take the file") {
		t.Errorf("wrong bytes: %v", err)
	}
	// A peer that says it holds more than the file is not followed.
	fq := q.rb.o.Updater.(*fakeUpdater)
	fq.mu.Lock()
	fq.holdAt = int64(len(body)) + 10
	fq.mu.Unlock()
	if err := q.ra.SendFile(context.Background(), "r.fwi", int64(len(body)), sha, 0, opener(body)); err == nil || !strings.Contains(err.Error(), "holds") {
		t.Errorf("a peer holding more than the file: %v", err)
	}
	fq.mu.Lock()
	fq.holdAt = 0
	fq.mu.Unlock()
	// Control: the right hash goes through the same pair.
	if err := q.ra.SendFile(context.Background(), "r.fwi", int64(len(body)), sha, 0, opener(body)); err != nil {
		t.Errorf("the control: %v", err)
	}
	// A file that ends early is an error here, not a hang.
	err = q.ra.SendFile(context.Background(), "short.fwi", int64(len(body))+10, sha, 0, opener(body))
	if err == nil || !strings.Contains(err.Error(), "ended at") {
		t.Errorf("a short file: %v", err)
	}
}

// The pin applies to the file's connection as to the heartbeat's: a box pinning the wrong
// certificate cannot send, and nothing reaches the peer's updater.
func TestSendFileNeedsThePin(t *testing.T) {
	fb := &fakeUpdater{}
	pairUpdater = [2]PeerUpdater{nil, fb}
	// A pins B (good), B pins itself: A's certificate is not trusted by B.
	p := newPair(t, good, func(a, b *Identity) string { return b.Fingerprint })
	pairUpdater = [2]PeerUpdater{}
	body, sha := payloadBytes(10_000)
	if err := p.ra.SendFile(context.Background(), "r.fwi", int64(len(body)), sha, 0, opener(body)); err == nil {
		t.Error("a file crossed a refused channel")
	}
	if len(fb.held) != 0 {
		t.Error("the peer's updater was given bytes through a refused pin")
	}
}

// update-install and update-revert go to the peer on the first channel and are answered by id; the
// peer's refusal, and a peer with no updater, are errors to the sender; the heartbeat carries each
// box's release and update state.
func TestPeerInstallAndRevert(t *testing.T) {
	fb := &fakeUpdater{installOK: []string{"arch: pass x86_64", "version: pass 1.0.0 to 1.1.0"}}
	p := updatePair(t, nil, fb, goodA)
	eventually(t, "connected", func() bool { return p.ra.Peer().Reachable && p.rb.Peer().Reachable })
	rows, err := p.ra.PeerInstall(context.Background(), "r.fwi", "abc", "1.1.0", "update-pair", nil)
	if err != nil || len(rows) != 2 || rows[1] != "version: pass 1.0.0 to 1.1.0" {
		t.Fatalf("%v %v", rows, err)
	}
	if len(fb.installs) != 1 || fb.installs[0] != "r.fwi|abc|1.1.0|update-pair" {
		t.Errorf("the peer was asked %v", fb.installs)
	}
	fb.installEr = errors.New("E-UPDATE-PREFLIGHT: not enough space on the ESP")
	if _, err := p.ra.PeerInstall(context.Background(), "r.fwi", "abc", "1.1.0", "update-pair", nil); err == nil || !strings.Contains(err.Error(), "not enough space") {
		t.Errorf("a refusal on the peer: %v", err)
	}
	if err := p.ra.PeerRevert(context.Background(), "update-pair"); err != nil || fb.reverts != 1 {
		t.Fatalf("revert: %v %d", err, fb.reverts)
	}
	fb.revertEr = errors.New("nothing to go back to")
	if err := p.ra.PeerRevert(context.Background(), "update-pair"); err == nil || !strings.Contains(err.Error(), "nothing to go back to") {
		t.Errorf("%v", err)
	}
	// No updater on the peer.
	q := updatePair(t, nil, nil, goodA)
	eventually(t, "connected", func() bool { return q.ra.Peer().Reachable })
	if _, err := q.ra.PeerInstall(context.Background(), "r.fwi", "abc", "1.1.0", "x", nil); err == nil || !strings.Contains(err.Error(), "takes no update requests") {
		t.Errorf("%v", err)
	}
	// What the heartbeat carries.
	v, st, ok := p.ra.PeerRunning()
	if !ok || v != "1.1.0" || st != "idle" {
		t.Errorf("the peer runs %q, update %q, heard %v", v, st, ok)
	}
}

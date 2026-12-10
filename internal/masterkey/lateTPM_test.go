package masterkey

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"

	"flintwall.org/flintwall/internal/store"
)

// fakeTPM stands in for a TPM that is slow to appear. Its seal and unseal are reversible and
// need no device, and the tests below swap the TPM in and out the way a driver loading late does.
type fakeTPM struct{}

func (fakeTPM) Send(c []byte) ([]byte, error) { return nil, errors.New("fake") }
func (fakeTPM) Close() error                  { return nil }

func openFake() (transport.TPMCloser, error) { return fakeTPM{}, nil }

type late struct {
	present  atomic.Bool
	unsealed atomic.Int32
	refuse   atomic.Bool
	clock    atomic.Int64
}

func (l *late) now() time.Time { return time.Unix(1_800_000_000+l.clock.Load(), 0) }
func (l *late) advance(d time.Duration) {
	l.clock.Add(int64(d / time.Second))
}

func (l *late) options(dir string) Options {
	return Options{
		Dir: dir,
		Now: l.now,
		Probe: func() OpenTPM {
			if !l.present.Load() {
				return nil
			}
			return openFake
		},
		seal: func(_ tpmConn, key []byte, policy string, _ []byte) (sealedFile, error) {
			rev := make([]byte, len(key))
			for i := range key {
				rev[len(key)-1-i] = key[i]
			}
			return sealedFile{Version: 1, Policy: policy, Public: []byte("pub"), Private: rev, SRKName: []byte("srk")}, nil
		},
		unseal: func(_ tpmConn, sf sealedFile) ([]byte, error) {
			l.unsealed.Add(1)
			if l.refuse.Load() {
				return nil, errors.New("policy failed")
			}
			key := make([]byte, len(sf.Private))
			for i := range key {
				key[len(key)-1-i] = sf.Private[i]
			}
			return key, nil
		},
	}
}

// A box sealed to its TPM whose TPM driver appears a little after flintwalld starts must
// unlock when the TPM does, not stay locked until a manual recover. The control: with the TPM
// there from the start it opens, and with it never there it stays locked.
func TestSealedKeyUnlocksWhenTPMAppearsLate(t *testing.T) {
	var l late
	dir := t.TempDir()
	l.present.Store(true)
	k, err := Open(l.options(dir))
	if err != nil {
		t.Fatal(err)
	}
	want, err := k.Key()
	if err != nil {
		t.Fatal("control: a box with its TPM from the start:", err)
	}

	l.present.Store(false)
	k, err = Open(l.options(dir))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := k.Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Fatalf("control: no TPM yet but the key is %v", err)
	}
	if st := k.Status(); !st.Locked || st.TPMPresent {
		t.Fatalf("status with no TPM yet: %+v", st)
	}
	l.advance(time.Minute)
	if _, err := k.Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Fatalf("control: still no TPM after a minute: %v", err)
	}

	l.present.Store(true)
	// Not at once: tries are rate-limited, so a store asking in a loop doesn't hammer the TPM.
	before := l.unsealed.Load()
	if _, err := k.Key(); err != nil {
		l.advance(time.Minute)
	}
	got, err := k.Key()
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("the TPM appeared and the key is still %v", err)
	}
	if st := k.Status(); st.Locked || st.Mode != ModeTPM || !st.TPMPresent || st.Reason != "" {
		t.Fatalf("status after the TPM appeared: %+v", st)
	}
	if n := l.unsealed.Load() - before; n != 1 {
		t.Errorf("%d unseals to unlock", n)
	}
}

// A TPM that is there but refuses the key (new hardware, pcr7 changed) is not retried: only a
// missing or unopenable TPM can pass by waiting. Recover is how that one is unlocked.
func TestRefusedUnsealIsNotRetried(t *testing.T) {
	var l late
	dir := t.TempDir()
	l.present.Store(true)
	if _, err := Open(l.options(dir)); err != nil {
		t.Fatal(err)
	}
	l.refuse.Store(true)
	k, err := Open(l.options(dir))
	if err != nil {
		t.Fatal(err)
	}
	n := l.unsealed.Load()
	for i := 0; i < 5; i++ {
		l.advance(time.Minute)
		if _, err := k.Key(); !errors.Is(err, store.ErrKeyLocked) {
			t.Fatal(err)
		}
	}
	if l.unsealed.Load() != n {
		t.Error("a refused unseal was tried again")
	}
	l.refuse.Store(false) // and the same box unseals once the TPM agrees, on the next start
	if k2, err := Open(l.options(dir)); err != nil {
		t.Fatal(err)
	} else if _, err := k2.Key(); err != nil {
		t.Fatalf("control: %v", err)
	}
}

// The new-box half: no key yet, the platform advertises a TPM, and the device isn't
// usable yet. The key is not made as a file, which would stay a file with no recovery key; the
// keeper waits and seals a key when the TPM appears. The control: a box that advertises no TPM
// gets a key file.
func TestNewBoxWaitsForAdvertisedTPM(t *testing.T) {
	var l late
	dir := t.TempDir()
	o := l.options(dir)
	o.Advertised = func() bool { return true }
	k, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFileName)); err == nil {
		t.Fatal("a box with a TPM on the way got a key file")
	}
	if _, err := k.Key(); !errors.Is(err, store.ErrKeyLocked) || !strings.Contains(err.Error(), "TPM") {
		t.Fatalf("locked reason: %v", err)
	}
	l.advance(time.Minute)
	if _, err := k.Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Fatalf("no TPM yet: %v", err)
	}

	l.present.Store(true)
	l.advance(time.Minute)
	key, err := k.Key()
	if err != nil || len(key) != 32 {
		t.Fatalf("the TPM appeared: %v", err)
	}
	if st := k.Status(); st.Mode != ModeTPM || st.Locked || st.Policy != PolicyNone {
		t.Fatalf("status: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, SealedFileName)); err != nil {
		t.Error("no sealed key written:", err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFileName)); err == nil {
		t.Error("a key file was written as well")
	}
	// The next start unseals the same key.
	var l2 late
	l2.present.Store(true)
	k2, err := Open(l2.options(dir))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := k2.Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the start after: %v", err)
	}

	// Control: nothing advertised, nothing waited for: a key file.
	var l3 late
	other := t.TempDir()
	k3, err := Open(l3.options(other))
	if err != nil {
		t.Fatal(err)
	}
	if st := k3.Status(); st.Mode != ModeFile || st.Locked {
		t.Fatalf("a box with no TPM: %+v", st)
	}
}

// Open waits a bounded time for an advertised TPM before it gives up for now.
func TestNewBoxOpenWaitsBriefly(t *testing.T) {
	var l late
	o := l.options(t.TempDir())
	o.Advertised = func() bool { return true }
	o.Wait = 3 * time.Second
	go func() {
		time.Sleep(300 * time.Millisecond)
		l.present.Store(true)
	}()
	k, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	if st := k.Status(); st.Mode != ModeTPM || st.Locked {
		t.Fatalf("the TPM came up during the wait: %+v", st)
	}
	// And a TPM that never comes up costs only the wait.
	var never late
	o = never.options(t.TempDir())
	o.Advertised = func() bool { return true }
	o.Wait = 300 * time.Millisecond
	start := time.Now()
	k, err = Open(o)
	if err != nil || !k.Status().Locked || time.Since(start) > 3*time.Second {
		t.Fatalf("a TPM that never came: %v %+v after %v", err, k.Status(), time.Since(start))
	}
}

// With no key on disk and secrets in a store, the keeper makes none, with a TPM or without
// one: the key's dataset may simply not have mounted. The control is the same box with empty stores.
func TestNoKeyIsMadeOverExistingSecrets(t *testing.T) {
	for _, withTPM := range []bool{false, true} {
		l := &late{}
		l.present.Store(withTPM)
		store := t.TempDir()
		if err := os.WriteFile(filepath.Join(store, "s1abc.json"), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		o := l.options(dir)
		o.Stores = []string{store}
		k, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := k.Key(); err == nil || !strings.Contains(err.Error(), "secrets") {
			t.Errorf("tpm=%v: a key was given over existing secrets: %v", withTPM, err)
		}
		if st := k.Status(); !st.Locked {
			t.Errorf("tpm=%v: %+v", withTPM, st)
		}
		for _, n := range []string{KeyFileName, SealedFileName} {
			if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
				t.Errorf("tpm=%v: %s was written", withTPM, n)
			}
		}
		// The control: nothing in the store, so this is a new box.
		o = l.options(t.TempDir())
		o.Stores = []string{t.TempDir()}
		c, err := Open(o)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Key(); err != nil {
			t.Errorf("tpm=%v control: %v", withTPM, err)
		}
	}
}

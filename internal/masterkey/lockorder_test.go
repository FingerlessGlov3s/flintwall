package masterkey

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// fixedKey is a key source with a known key, for writing secrets before the keeper is locked.
type fixedKey []byte

func (f fixedKey) Key() ([]byte, error) { return f, nil }

// hookedKey is the keeper as a store sees it, saying when a store asks it for the key. When it
// fires, the asking goroutine holds that store's lock.
type hookedKey struct {
	k     *Keeper
	once  sync.Once
	asked chan struct{}
}

func (h *hookedKey) Key() ([]byte, error) {
	h.once.Do(func() { close(h.asked) })
	return h.k.Key()
}

// lockedBox makes a box whose key is locked with no TPM (master.tpm lost, master.recovery
// there), whose secret store holds one secret under key, and returns the recovery key's text.
func lockedBox(t *testing.T, key []byte) (dir, secrets, ref, text string) {
	t.Helper()
	dir, secrets = t.TempDir(), t.TempDir()
	text, raw, err := newRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	rf, err := wrap(key, raw, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(rf)
	if err := os.WriteFile(filepath.Join(dir, RecoveryFileName), data, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := store.OpenSecrets(secrets, fixedKey(key), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if ref, err = st.Put([]byte("a secret")); err != nil {
		t.Fatal(err)
	}
	return dir, secrets, ref, text
}

// TestRecoverWhileStoreAsks is this: a store asking the locked keeper for its key while recover
// checks the recovered key against that store. The store's lock is held while it asks the keeper,
// and recover asks the store, so if recover held the keeper's lock across the check, each would
// wait for the other for good. The interleaving is forced: the check doesn't start until a store
// reader holds the store's lock and is asking the keeper.
func TestRecoverWhileStoreAsks(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	dir, secrets, ref, text := lockedBox(t, key)
	k, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !k.Status().Locked {
		t.Fatal("control: the box isn't locked")
	}
	h := &hookedKey{k: k, asked: make(chan struct{})}
	st, err := store.OpenSecrets(secrets, h, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ref); !errors.Is(err, store.ErrKeyLocked) {
		t.Fatalf("control: a locked store read %v", err)
	}
	// Re-arm the hook for the forced interleaving.
	h.once, h.asked = sync.Once{}, make(chan struct{})

	readerDone := make(chan error, 1)
	recoverDone := make(chan error, 1)
	go func() {
		recoverDone <- k.Recover(text, func(got []byte) bool {
			// Recover is now as far as checking the key. Start a reader, and wait until it holds
			// the store's lock and is asking the keeper, then check the key against the store.
			go func() {
				_, err := st.Get(ref)
				readerDone <- err
			}()
			<-h.asked
			return st.Opens(got)
		})
	}()
	timeout := time.After(10 * time.Second)
	select {
	case err := <-recoverDone:
		if err != nil {
			t.Fatal("recover:", err)
		}
	case <-timeout:
		t.Fatal("deadlock: recover and a store reader are each waiting for the other's lock")
	}
	select {
	case err := <-readerDone:
		// The reader asked before the key was recovered, or after: either answer is right, but it
		// has to answer.
		if err != nil && !errors.Is(err, store.ErrKeyLocked) {
			t.Errorf("the reader: %v", err)
		}
	case <-timeout:
		t.Fatal("the store reader never finished")
	}

	// After recover, the store reads with the recovered key, and a box with no TPM keeps it in a
	// key file.
	got, err := st.Get(ref)
	if err != nil || string(got) != "a secret" {
		t.Fatalf("after recover: %q, %v", got, err)
	}
	if s := k.Status(); s.Locked || s.Mode != ModeFile {
		t.Errorf("after recover: %+v", s)
	}
	if onDisk, err := os.ReadFile(filepath.Join(dir, KeyFileName)); err != nil || !bytes.Equal(onDisk, key) {
		t.Errorf("key file after recover: %v", err)
	}
}

// TestRecoverRefusedChangesNothing: a recovered key that doesn't open the store is refused, the
// keeper stays locked and nothing is written, so a refusal can't make secrets unreadable. The
// control is the same box with the right store.
func TestRecoverRefusedChangesNothing(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	dir, _, _, text := lockedBox(t, key)
	// A store whose secret is under another key.
	_, otherSecrets, _, _ := lockedBox(t, bytes.Repeat([]byte{9}, 32))
	k, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.OpenSecrets(otherSecrets, k, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Recover(text, other.Opens); err == nil {
		t.Fatal("a key that doesn't open the store was taken")
	}
	if !k.Status().Locked {
		t.Error("a refused recover unlocked")
	}
	if _, err := k.Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Errorf("a refused recover gave a key: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFileName)); err == nil {
		t.Error("a refused recover wrote a key file")
	}
	// Control: the right check passes on the same keeper.
	if err := k.Recover(text, func(got []byte) bool { return bytes.Equal(got, key) }); err != nil {
		t.Fatal("control:", err)
	}
	if got, err := k.Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("control: after recover %v", err)
	}
}

// TestRecoverNoTPMLeavesOneKeyFile is this: on a box with no TPM, Recover writes master.key and
// takes master.tpm away. When the sealed file can't be deleted (here it is a directory with
// something in it, so Remove fails), the next Open must still come up with the recovered key, not
// fail with "both exist". The control is the same box where the file can be deleted.
func TestRecoverNoTPMLeavesOneKeyFile(t *testing.T) {
	for _, stuck := range []bool{false, true} {
		key := bytes.Repeat([]byte{7}, 32)
		dir, _, _, text := lockedBox(t, key)
		sealed := filepath.Join(dir, SealedFileName)
		if stuck {
			if err := os.MkdirAll(filepath.Join(sealed, "x"), 0o700); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(sealed, []byte("stale"), 0o600); err != nil {
			t.Fatal(err)
		}
		k, err := Open(Options{Dir: dir})
		if err != nil {
			t.Fatal(err)
		}
		if err := k.Recover(text, nil); err != nil {
			t.Fatalf("stuck=%v: recover: %v", stuck, err)
		}
		again, err := Open(Options{Dir: dir})
		if err != nil {
			t.Fatalf("stuck=%v: reopening after recover: %v", stuck, err)
		}
		if got, err := again.Key(); err != nil || !bytes.Equal(got, key) {
			t.Fatalf("stuck=%v: reopened key %v", stuck, err)
		}
	}
}

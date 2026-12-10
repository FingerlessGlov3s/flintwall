package masterkey

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"flintwall.org/flintwall/internal/store"
)

func TestKeyFile(t *testing.T) {
	dir := t.TempDir()
	k, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	key, err := k.Key()
	if err != nil || len(key) != 32 {
		t.Fatalf("key %d bytes, %v", len(key), err)
	}
	if st := k.Status(); st.Mode != ModeFile || st.Locked || st.TPMPresent || st.Recovery {
		t.Errorf("status %+v", st)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(dir, KeyFileName))
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("key file mode %v, %v", fi.Mode(), err)
		}
	}
	again, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if k2, _ := again.Key(); !bytes.Equal(k2, key) {
		t.Error("the key changed on reopening")
	}
	if _, err := again.NewRecoveryKey(); err == nil {
		t.Error("a key file box made a recovery key")
	}
	if err := again.Reseal(PolicyPCR7); err == nil {
		t.Error("a key file box resealed")
	}
}

func TestBothFilesRefused(t *testing.T) {
	dir := t.TempDir()
	if _, err := Open(Options{Dir: dir}); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Options{Dir: dir}); err != nil {
		t.Fatal("control: one key file opens:", err)
	}
	os.WriteFile(filepath.Join(dir, SealedFileName), []byte("{}"), 0o600)
	if _, err := Open(Options{Dir: dir}); err == nil {
		t.Error("a key file and a sealed key both there was taken")
	}
}

func TestRecoveryKeyText(t *testing.T) {
	text, raw, err := newRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(text) != 39 || strings.Count(text, "-") != 7 {
		t.Errorf("recovery key %q isn't eight groups of four", text)
	}
	for _, spelt := range []string{text, strings.ToLower(text), strings.ReplaceAll(text, "-", " "), strings.ReplaceAll(text, "-", "")} {
		got, err := parseRecoveryKey(spelt)
		if err != nil || !bytes.Equal(got, raw) {
			t.Errorf("%q read as %x, %v", spelt, got, err)
		}
	}
	if _, err := parseRecoveryKey(text[:20]); err == nil || strings.Contains(err.Error(), text[:20]) {
		t.Errorf("a short key: %v", err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	rf, err := wrap(key, raw, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unwrap(rf, raw); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("control: unwrap gives %x, %v", got, err)
	}
	_, other, _ := newRecoveryKey()
	if _, err := unwrap(rf, other); err == nil {
		t.Error("another recovery key unwrapped it")
	}
	if bytes.Contains(rf.Ciphertext, key) {
		t.Error("the key is in the recovery file as it is")
	}
}

// sim is the simulator's address, for the TPM tests: FLINTWALL_TPM_SIM=127.0.0.1:2321, with
// tpm_server running and started up. The lab's run sets it.
func sim(t *testing.T) OpenTPM {
	addr := os.Getenv("FLINTWALL_TPM_SIM")
	if addr == "" {
		t.Skip("FLINTWALL_TPM_SIM isn't set: no TPM simulator")
	}
	return Simulator(addr)
}

// extendPCR7 changes the Secure Boot measurement, as a changed boot state would.
func extendPCR7(t *testing.T, open OpenTPM) {
	t.Helper()
	d := sha256.Sum256([]byte("a changed boot state"))
	_, err := withTPM(open, func(c tpmConn) (any, error) {
		return tpm2.PCRExtend{PCRHandle: tpm2.AuthHandle{Handle: tpm2.TPMHandle(7), Auth: tpm2.PasswordAuth(nil)},
			Digests: tpm2.TPMLDigestValues{Digests: []tpm2.TPMTHA{{HashAlg: tpm2.TPMAlgSHA256, Digest: d[:]}}}}.Execute(c)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestTPM(t *testing.T) {
	open := sim(t)
	dir := t.TempDir()
	k, err := Open(Options{Dir: dir, TPM: open})
	if err != nil {
		t.Fatal(err)
	}
	key, err := k.Key()
	if err != nil {
		t.Fatal(err)
	}
	st := k.Status()
	if st.Mode != ModeTPM || st.Policy != PolicyNone || st.Locked || st.Recovery {
		t.Fatalf("a new sealed key: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dir, KeyFileName)); err == nil {
		t.Error("a sealed box wrote a key file")
	}
	sealed, _ := os.ReadFile(filepath.Join(dir, SealedFileName))
	if bytes.Contains(sealed, key) {
		t.Error("the key is in master.tpm as it is")
	}
	reopen := func() *Keeper {
		t.Helper()
		k, err := Open(Options{Dir: dir, TPM: open})
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	if got, err := reopen().Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("unsealing at the next start: %v", err)
	}
	text, err := k.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}

	// No policy: a changed boot state still unseals, so no update can lock the secrets away.
	extendPCR7(t, open)
	if got, err := reopen().Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("policy none after PCR 7 changed: %v", err)
	}

	// PCR 7: the same unseals until the boot state changes, then it's locked.
	if err := k.Reseal(PolicyPCR7); err != nil {
		t.Fatal(err)
	}
	k2 := reopen()
	if got, err := k2.Key(); err != nil || !bytes.Equal(got, key) || k2.Status().Policy != PolicyPCR7 {
		t.Fatalf("control: pcr7 with PCR 7 unchanged: %v, %+v", err, k2.Status())
	}
	extendPCR7(t, open)
	locked := reopen()
	if _, err := locked.Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Fatalf("pcr7 after PCR 7 changed unsealed: %v", err)
	}
	if st := locked.Status(); !st.Locked || !strings.Contains(st.Reason, "recover") {
		t.Errorf("locked status %+v", st)
	}

	// Recover: a wrong recovery key and a key that opens nothing are refused, and change nothing.
	_, other, _ := newRecoveryKey()
	if err := locked.Recover(recoveryEncoding.EncodeToString(other), nil); err == nil {
		t.Error("a wrong recovery key recovered")
	}
	if err := locked.Recover(text, func([]byte) bool { return false }); err == nil {
		t.Error("a key that opens nothing was sealed")
	}
	if !locked.Status().Locked {
		t.Fatal("a refused recover unlocked")
	}
	if err := locked.Recover(text, func(k []byte) bool { return bytes.Equal(k, key) }); err != nil {
		t.Fatal(err)
	}
	if got, err := locked.Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("after recover: %v", err)
	}
	// Sealed again to PCR 7 as it is now, so the next start unseals.
	if got, err := reopen().Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the start after recover: %v", err)
	}
	if err := locked.Recover(text, nil); err == nil {
		t.Error("recover on an unlocked key did something")
	}

	// A new recovery key retires the old one.
	newer, err := locked.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	rf, _ := locked.readRecovery()
	oldRaw, _ := parseRecoveryKey(text)
	newRaw, _ := parseRecoveryKey(newer)
	if _, err := unwrap(rf, oldRaw); err == nil {
		t.Error("the retired recovery key still opens the recovery file")
	}
	if _, err := unwrap(rf, newRaw); err != nil {
		t.Error("control: the new recovery key doesn't open it:", err)
	}
}

// TestRecoverWithNoTPM is new hardware with no TPM: recover writes a key file.
func TestRecoverWithNoTPM(t *testing.T) {
	open := sim(t)
	dir := t.TempDir()
	k, err := Open(Options{Dir: dir, TPM: open})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := k.Key()
	text, err := k.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	moved, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !moved.Status().Locked {
		t.Fatal("a sealed key opened with no TPM")
	}
	if err := moved.Recover(text, nil); err != nil {
		t.Fatal(err)
	}
	again, err := Open(Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := again.Key(); err != nil || !bytes.Equal(got, key) || again.Status().Mode != ModeFile {
		t.Fatalf("after recover on a box with no TPM: %v %+v", err, again.Status())
	}
}

package masterkey

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"flintwall.org/flintwall/internal/store"
)

func TestCheckSRKName(t *testing.T) {
	if err := checkSRKName([]byte("a"), []byte("a")); err != nil {
		t.Errorf("the same name: %v", err)
	}
	if err := checkSRKName(nil, []byte("b")); err != nil {
		t.Errorf("nothing kept is nothing to compare: %v", err)
	}
	if err := checkSRKName([]byte("a"), []byte("b")); !errors.Is(err, ErrTPMChanged) {
		t.Errorf("another name: %v", err)
	}
	if err := checkSRKName([]byte("a"), nil); !errors.Is(err, ErrTPMChanged) {
		t.Errorf("no name at all: %v", err)
	}
}

// A-2264: the storage root key's name is kept beside the sealed key when it is first sealed, and a TPM
// that answers with another name is refused at the next unseal: the key stays locked, as for one
// that will not unseal, with its own status and no retry. The control is the TPM that sealed it.
func TestAnotherStorageRootKeyIsRefusedAtUnseal(t *testing.T) {
	dir := t.TempDir()
	a := &bound{id: "machine-a"}
	k := open(t, a.options(dir))
	key, err := k.Key()
	if err != nil {
		t.Fatal(err)
	}
	if st := k.Status(); st.TPMIdentity != "recorded" {
		t.Fatalf("a new sealed key's identity: %+v", st)
	}
	data, _ := os.ReadFile(filepath.Join(dir, SealedFileName))
	if !bytes.Contains(data, []byte("srk-name")) {
		t.Fatalf("the name isn't in the file: %s", data)
	}
	if got, err := open(t, a.options(dir)).Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("control: the TPM that sealed it: %v", err)
	}

	// Something else answers CreatePrimary: the same code path, a different name. Its own sealed
	// blobs are not what is asked, so the fake would load the blob if the name weren't checked.
	other := &bound{id: "machine-b"}
	moved := open(t, other.options(dir))
	if _, err := moved.Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Fatalf("another TPM unlocked the key: %v", err)
	}
	st := moved.Status()
	if st.TPMIdentity != "changed" || !st.Locked {
		t.Errorf("status after another TPM: %+v", st)
	}
	if moved.retry {
		t.Error("a refused TPM is looked at again")
	}
}

// Seal in place, on the TPM that is now there: a policy change refuses another storage root key and
// writes nothing. The control is the same change on the right TPM.
func TestResealRefusesAnotherStorageRootKey(t *testing.T) {
	dir := t.TempDir()
	a := &bound{id: "machine-a"}
	k := open(t, a.options(dir))
	if _, err := k.Key(); err != nil {
		t.Fatal(err)
	}
	if err := k.Reseal(PolicyPCR7); err != nil {
		t.Fatalf("control: reseal on the same TPM: %v", err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, SealedFileName))
	a.id = "machine-b" // the TPM now answers with another key
	err := k.Reseal(PolicyNone)
	if !errors.Is(err, ErrTPMChanged) {
		t.Fatalf("reseal on another TPM: %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, SealedFileName))
	if !bytes.Equal(before, after) {
		t.Error("a refused reseal changed master.tpm")
	}
	if st := k.Status(); st.TPMIdentity != "changed" {
		t.Errorf("status after a refused reseal: %+v", st)
	}
}

// Recover is the way through: with the recovery key a new TPM is accepted and its name kept, and the
// old one is then the one that is refused.
func TestRecoverKeepsTheNewTPMsName(t *testing.T) {
	dir := t.TempDir()
	a := &bound{id: "machine-a"}
	k := open(t, a.options(dir))
	key, _ := k.Key()
	text, err := k.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	b := &bound{id: "machine-b"}
	moved := open(t, b.options(dir))
	if err := moved.Recover(text, func(k []byte) bool { return bytes.Equal(k, key) }); err != nil {
		t.Fatal(err)
	}
	if st := moved.Status(); st.Locked || st.TPMIdentity != "recorded" {
		t.Fatalf("after recover: %+v", st)
	}
	if got, err := open(t, b.options(dir)).Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the new TPM at the next start: %v", err)
	}
	if _, err := open(t, a.options(dir)).Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Errorf("the old TPM after the move: %v", err)
	}
}

// A key sealed before the name was kept has none to compare: it unseals, and the name is kept at that
// start. After that the same refusal holds.
func TestAKeySealedBeforeTheNameWasKeptGetsOne(t *testing.T) {
	dir := t.TempDir()
	a := &bound{id: "machine-a", noName: true}
	k := open(t, a.options(dir))
	key, _ := k.Key()
	if data, _ := os.ReadFile(filepath.Join(dir, SealedFileName)); bytes.Contains(data, []byte("srk-name")) {
		t.Fatal("control: the old-style file already has a name")
	}
	a.noName = false
	again := open(t, a.options(dir))
	if got, err := again.Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the old-style key at the next start: %v", err)
	}
	if st := again.Status(); st.TPMIdentity != "recorded" {
		t.Errorf("the name wasn't kept: %+v", st)
	}
	if _, err := open(t, (&bound{id: "machine-b"}).options(dir)).Key(); !errors.Is(err, store.ErrKeyLocked) {
		t.Errorf("another TPM after the name was kept: %v", err)
	}
}

// A key made as a file because the TPM was not there moves into the TPM on request. The
// sealed blob is checked first, the key file never sits beside master.tpm at the end, and the next
// start unseals the same key. Controls: a sealed box and a box with no TPM refuse.
func TestSealToTPMMovesAKeyFile(t *testing.T) {
	dir := t.TempDir()
	first := open(t, Options{Dir: dir}) // no TPM yet: a key file
	key, err := first.Key()
	if err != nil || first.Status().Mode != ModeFile {
		t.Fatalf("a key file box: %v %+v", err, first.Status())
	}
	if err := first.SealToTPM(); err == nil {
		t.Fatal("sealed with no TPM")
	}
	a := &bound{id: "machine-a"}
	k := open(t, a.options(dir)) // the TPM is there at the next start, and the key is still a file
	if st := k.Status(); st.Mode != ModeFile || !st.TPMPresent {
		t.Fatalf("the file with a TPM present: %+v", st)
	}
	if err := k.SealToTPM(); err != nil {
		t.Fatal(err)
	}
	if st := k.Status(); st.Mode != ModeTPM || st.Locked || st.Policy != PolicyNone {
		t.Fatalf("after sealing: %+v", st)
	}
	for _, n := range []string{KeyFileName, KeyFileName + ".old", SealedFileName + ".new"} {
		if _, err := os.Stat(filepath.Join(dir, n)); err == nil {
			t.Errorf("%s is still there", n)
		}
	}
	if got, err := open(t, a.options(dir)).Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("the next start: %v", err)
	}
	if err := k.SealToTPM(); err == nil {
		t.Error("control: a sealed box sealed again")
	}
}

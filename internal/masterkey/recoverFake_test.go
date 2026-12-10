package masterkey

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/store"
)

// bound is a fake machine's TPM: what it seals only it unseals, as a real TPM's storage root key
// is its own. broken makes it refuse everything, as a failed one does. No simulator is needed, so
// these run everywhere.
type bound struct {
	id     string
	broken bool
	// noName seals as a release did before the storage root key's name was kept.
	noName bool
}

func (b *bound) options(dir string) Options {
	return Options{
		Dir:   dir,
		Probe: func() OpenTPM { return openFake },
		seal: func(_ tpmConn, key []byte, policy string, expect []byte) (sealedFile, error) {
			if err := checkSRKName(expect, []byte(b.id)); err != nil {
				return sealedFile{}, err
			}
			sf := sealedFile{Version: 1, Policy: policy, Public: []byte(b.id), Private: append([]byte("sealed:"), key...)}
			if !b.noName {
				sf.SRKName = []byte(b.id)
			}
			return sf, nil
		},
		unseal: func(_ tpmConn, sf sealedFile) ([]byte, error) {
			if b.broken {
				return nil, errors.New("the TPM is not responding")
			}
			if err := checkSRKName(sf.SRKName, []byte(b.id)); err != nil {
				return nil, err
			}
			if string(sf.Public) != b.id {
				return nil, errors.New("the object was sealed under another storage root key")
			}
			return bytes.TrimPrefix(sf.Private, []byte("sealed:")), nil
		},
	}
}

func open(t *testing.T, o Options) *Keeper {
	t.Helper()
	k, err := Open(o)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// The operator's way back when the TPM breaks or the disks move to another machine: the recovery
// key unlocks the key on a machine with a different TPM, with a broken one, and with none. The
// control is the original TPM, which unlocks without it; each locked case first proves it is
// locked, and a wrong recovery key changes nothing.
func TestRecoveryKeyRestoresAccessOnOtherHardware(t *testing.T) {
	dir := t.TempDir()
	a := &bound{id: "machine-a"}
	k := open(t, a.options(dir))
	key, err := k.Key()
	if err != nil {
		t.Fatal(err)
	}
	if st := k.Status(); st.Mode != ModeTPM || st.Recovery {
		t.Fatalf("a new box: %+v", st)
	}
	text, err := k.NewRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if st := k.Status(); !st.Recovery {
		t.Fatalf("after new-recovery-key: %+v", st)
	}
	if got, err := open(t, a.options(dir)).Key(); err != nil || !bytes.Equal(got, key) {
		t.Fatalf("control: the same TPM: %v", err)
	}

	opens := func(k []byte) bool { return bytes.Equal(k, key) }
	for _, c := range []struct {
		name string
		tpm  *bound
	}{{"another machine's TPM", &bound{id: "machine-b"}}, {"the TPM broken", &bound{id: "machine-a", broken: true}}} {
		moved := open(t, c.tpm.options(dir))
		if _, err := moved.Key(); !errors.Is(err, store.ErrKeyLocked) {
			t.Fatalf("%s: not locked: %v", c.name, err)
		}
		if err := moved.Recover(recoveryEncoding.EncodeToString(make([]byte, 20)), opens); err == nil {
			t.Fatalf("%s: a wrong recovery key recovered", c.name)
		}
		if !moved.Status().Locked {
			t.Fatalf("%s: a refused recover unlocked", c.name)
		}
		if c.tpm.broken {
			// A broken TPM can't take the key back; the box has to be moved to working hardware.
			if err := moved.Recover(text, opens); err == nil {
				t.Fatalf("%s: sealed to a TPM that refuses", c.name)
			}
			continue
		}
		if err := moved.Recover(text, opens); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got, err := open(t, c.tpm.options(dir)).Key(); err != nil || !bytes.Equal(got, key) {
			t.Fatalf("%s: the start after recover: %v", c.name, err)
		}
	}

	// And with no TPM at all, the key becomes a key file.
	dir2 := t.TempDir()
	a2 := &bound{id: "a"}
	k2 := open(t, a2.options(dir2))
	key2, _ := k2.Key()
	text2, _ := k2.NewRecoveryKey()
	none := open(t, Options{Dir: dir2})
	if !none.Status().Locked {
		t.Fatal("a sealed key opened with no TPM")
	}
	if err := none.Recover(text2, func(k []byte) bool { return bytes.Equal(k, key2) }); err != nil {
		t.Fatal(err)
	}
	if got, err := open(t, Options{Dir: dir2}).Key(); err != nil || !bytes.Equal(got, key2) {
		t.Fatalf("no TPM, after recover: %v", err)
	}
}

// The gap the alarm names: a key sealed to a TPM that was never given a recovery key has no way
// back once the TPM is lost. Recover says so and the key stays locked, and the status says there
// is no recovery key (which is what raises master-key-no-recovery-key).
func TestNoRecoveryKeyMeansNoWayBack(t *testing.T) {
	dir := t.TempDir()
	k := open(t, (&bound{id: "machine-a"}).options(dir))
	if _, err := k.Key(); err != nil {
		t.Fatal(err)
	}
	if k.Status().Recovery {
		t.Fatal("a recovery key from nowhere")
	}
	moved := open(t, (&bound{id: "machine-b"}).options(dir))
	err := moved.Recover("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA", nil)
	if err == nil || !strings.Contains(err.Error(), "no recovery key was ever made") {
		t.Fatalf("recover with no recovery file: %v", err)
	}
	if st := moved.Status(); !st.Locked || st.Recovery {
		t.Fatalf("status: %+v", st)
	}
}

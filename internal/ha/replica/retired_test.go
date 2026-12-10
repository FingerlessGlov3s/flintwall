package replica

import (
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/store"
)

// The retired set of API token secrets travels to the peer and merges by union (A-1492). The control: a
// store that is not a Retirer sends and takes nothing, and nothing the peer already had is lost.
func TestRetiredSetTravelsAndMergesByUnion(t *testing.T) {
	mk := func() *store.Secrets {
		s, err := store.OpenSecrets(t.TempDir(), store.KeyFile{Path: filepath.Join(t.TempDir(), "k")}, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	a, b := mk(), mk()
	ra, _ := a.Put([]byte("x"))
	rb, _ := b.Put([]byte("y"))
	if err := a.Retire(ra, store.RetiredRevoked); err != nil {
		t.Fatal(err)
	}
	if err := b.Retire(rb, store.RetiredRotated); err != nil {
		t.Fatal(err)
	}
	sent := retiredOf(a)
	if sent[ra] != store.RetiredRevoked || len(sent) != 1 {
		t.Fatalf("sent %v", sent)
	}
	if err := mergeRetired(b, sent); err != nil {
		t.Fatal(err)
	}
	if b.RetiredReason(ra) != store.RetiredRevoked || b.RetiredReason(rb) != store.RetiredRotated {
		t.Errorf("after the merge: %q %q", b.RetiredReason(ra), b.RetiredReason(rb))
	}
	if a.RetiredReason(rb) != "" {
		t.Error("the merge went both ways")
	}
	if retiredOf(plainSecrets{}) != nil || mergeRetired(plainSecrets{}, sent) != nil {
		t.Error("a store without a retired set sent or took one")
	}
}

type plainSecrets struct{}

func (plainSecrets) Get(string) ([]byte, error) { return nil, nil }
func (plainSecrets) PutAt(string, []byte) error { return nil }

package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A secret goes from one store of a box to another sealed (keep-auth, A-1882): adopted only when it
// opens with the box's key and names the reference it is given as. The control: a sealed file of the
// same key is adopted, keeps its creation time, and reads back.
func TestSealedAndAdopt(t *testing.T) {
	d := t.TempDir()
	key := KeyFile{Path: filepath.Join(d, "k")}
	now := func() time.Time { return time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC) }
	from, err := OpenSecrets(filepath.Join(d, "a"), key, now)
	if err != nil {
		t.Fatal(err)
	}
	to, err := OpenSecrets(filepath.Join(d, "b"), key, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	other, err := OpenSecrets(filepath.Join(d, "c"), KeyFile{Path: filepath.Join(d, "k2")}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	ref, _ := from.Put([]byte("hunter2-hash"))
	ref2, _ := from.Put([]byte("another"))
	sealed, err := from.Sealed(ref)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(sealed), "hunter2") {
		t.Fatal("the sealed file holds the value")
	}
	if _, err := from.Sealed("secret:01ARZ3NDEKTSV4RRFFQ69G5FAV"); err == nil {
		t.Fatal("a reference the store doesn't have is sealed")
	}
	// Under another key it doesn't open.
	if err := other.Adopt(ref, sealed); err == nil || !strings.Contains(err.Error(), "master key") {
		t.Fatalf("another key: %v", err)
	}
	if other.Has(ref) {
		t.Fatal("a refused file was stored")
	}
	// Given as another reference.
	if err := to.Adopt(ref2, sealed); err == nil {
		t.Fatal("a file adopted as another reference")
	}
	// A newer format is called newer.
	var m map[string]any
	json.Unmarshal(sealed, &m)
	m["format"], m["extra"] = SecretFormat+1, 1
	newer, _ := json.Marshal(m)
	if err := to.Adopt(ref, newer); err == nil || !strings.Contains(err.Error(), "newer") {
		t.Fatalf("a newer format: %v", err)
	}
	// The control.
	if err := to.Adopt(ref, sealed); err != nil {
		t.Fatal(err)
	}
	if v, err := to.Get(ref); err != nil || string(v) != "hunter2-hash" {
		t.Fatalf("%q %v", v, err)
	}
	if c, ok := to.Created(ref); !ok || !c.Equal(now()) {
		t.Fatalf("created %v", c)
	}
	// Again, the same value: kept. A different value under that reference: refused.
	if err := to.Adopt(ref, sealed); err != nil {
		t.Fatal(err)
	}
	s2, _ := from.Sealed(ref2)
	var f2 map[string]any
	json.Unmarshal(s2, &f2)
	f2["id"] = strings.TrimPrefix(ref, "secret:")
	swapped, _ := json.Marshal(f2)
	if err := to.Adopt(ref, swapped); err == nil {
		t.Fatal("another value under a held reference")
	}
	if b, _ := os.ReadFile(filepath.Join(d, "b", strings.TrimPrefix(ref, "secret:")+".json")); strings.Contains(string(b), "hunter2") {
		t.Fatal("the adopted file holds the value")
	}
}

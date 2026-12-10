package component

import (
	"archive/tar"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

type key struct {
	pub  PublicKey
	priv ed25519.PrivateKey
}

func newKey(t *testing.T, id byte) key {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k := key{priv: priv}
	k.pub.ID = [8]byte{id, 1, 2, 3, 4, 5, 6, 7}
	k.pub.Key = pub
	return k
}

// minisig signs as minisign does: ED, the BLAKE2b-512 hash, and the trusted comment.
func (k key) minisig(data []byte, trusted string) []byte {
	h := blake2b.Sum512(data)
	sig := ed25519.Sign(k.priv, h[:])
	line := base64.StdEncoding.EncodeToString(append(append([]byte("ED"), k.pub.ID[:]...), sig...))
	global := ed25519.Sign(k.priv, append(append([]byte{}, sig...), []byte(trusted)...))
	return []byte("untrusted comment: test\n" + line + "\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(global) + "\n")
}

var files = map[string]string{"bin/flintwall-ctr": "manager", "bin/crun": "runtime", "share/seccomp.json": "{}"}

func index(version, lo, hi string, fs map[string]string) Index {
	ix := Index{Name: Name, Version: version, Arch: Arch, MinCore: lo, MaxCore: hi}
	for _, p := range []string{"bin/crun", "bin/flintwall-ctr", "share/seccomp.json"} {
		if c, ok := fs[p]; ok {
			h := sha256.Sum256([]byte(c))
			mode := int64(0o755)
			if strings.HasPrefix(p, "share/") {
				mode = 0o644
			}
			ix.Entries = append(ix.Entries, Entry{Path: p, Size: int64(len(c)), Mode: mode, Hash: hex.EncodeToString(h[:])})
		}
	}
	return ix
}

func bundle(t *testing.T, k key, ix Index, members map[string]string, sigOver []byte) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	idx := ix.Encode()
	if sigOver == nil {
		sigOver = idx
	}
	add := func(n string, c []byte) {
		w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(c))})
		w.Write(c)
	}
	add(indexName, idx)
	add(sigName, k.minisig(sigOver, "name containers version "+ix.Version))
	for _, p := range []string{"bin/crun", "bin/flintwall-ctr", "share/seccomp.json", "bin/extra"} {
		if c, ok := members[p]; ok {
			add(p, []byte(c))
		}
	}
	w.Close()
	return b.Bytes()
}

func verify(b []byte, keys []PublicKey, core string) (Index, error) {
	return Verify(bytes.NewReader(b), int64(len(b)), Minisign(keys), core)
}

func TestGoodBundle(t *testing.T) {
	k := newKey(t, 1)
	b := bundle(t, k, index("1.2.0", "1.0.0", "1.9.99", files), files, nil)
	ix, err := verify(b, []PublicKey{k.pub}, "1.3.0")
	if err != nil {
		t.Fatal(err)
	}
	if ix.Version != "1.2.0" || ix.SignedBy == "" {
		t.Errorf("%+v", ix)
	}
	// GNU tar pads the last record with zero blocks, as the build's bundles have: that's no fault.
	padded := append(append([]byte{}, b...), make([]byte, 10240-len(b)%10240)...)
	if _, err := verify(padded, []PublicKey{k.pub}, "1.3.0"); err != nil {
		t.Errorf("a bundle padded to its record: %v", err)
	}
	dir := t.TempDir()
	r, _ := os.OpenRoot(dir)
	defer r.Close()
	if _, err := Extract(bytes.NewReader(b), int64(len(b)), Minisign{k.pub}, "1.3.0", r); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "bin", "crun")); string(got) != "runtime" {
		t.Error("crun wasn't written")
	}
}

// Each fault is refused before anything is written, with the good bundle above as the control.
func TestBadBundles(t *testing.T) {
	k, other := newKey(t, 1), newKey(t, 2)
	changed := map[string]string{"bin/flintwall-ctr": "manager", "bin/crun": "evil!!!", "share/seccomp.json": "{}"}
	extra := map[string]string{"bin/flintwall-ctr": "manager", "bin/crun": "runtime", "share/seccomp.json": "{}", "bin/extra": "x"}
	missing := map[string]string{"bin/flintwall-ctr": "manager", "share/seccomp.json": "{}"}
	ixGood := index("1.2.0", "1.0.0", "1.9.99", files)
	ixOther := ixGood
	ixOther.Name = "other"
	cases := map[string]struct {
		b    []byte
		core string
	}{
		"a changed file":           {bundle(t, k, ixGood, changed, nil), "1.3.0"},
		"an extra member":          {bundle(t, k, ixGood, extra, nil), "1.3.0"},
		"a missing member":         {bundle(t, k, ixGood, missing, nil), "1.3.0"},
		"an untrusted key":         {bundle(t, other, ixGood, files, nil), "1.3.0"},
		"a signature over another": {bundle(t, k, ixGood, files, []byte("something else")), "1.3.0"},
		"too old a control plane":  {bundle(t, k, ixGood, files, nil), "0.9.0"},
		"too new a control plane":  {bundle(t, k, ixGood, files, nil), "2.0.0"},
		"another component":        {bundle(t, k, ixOther, files, nil), "1.3.0"},
		"an index without crun":    {bundle(t, k, index("1.2.0", "1.0.0", "1.9.99", missing), missing, nil), "1.3.0"},
		// Found on the lab: printf x >> bundle was taken, as nothing read past the archive's end.
		"a byte after the end":   {append(bundle(t, k, ixGood, files, nil), 'x'), "1.3.0"},
		"a block after the end":  {append(bundle(t, k, ixGood, files, nil), bytes.Repeat([]byte{'y'}, 512)...), "1.3.0"},
		"a zero after the end":   {append(bundle(t, k, ixGood, files, nil), 0), "1.3.0"},
	}
	for name, c := range cases {
		if _, err := verify(c.b, []PublicKey{k.pub}, c.core); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	// Extract writes nothing at all for a bundle whose signature fails.
	dir := t.TempDir()
	r, _ := os.OpenRoot(dir)
	defer r.Close()
	b := cases["an untrusted key"].b
	Extract(bytes.NewReader(b), int64(len(b)), Minisign{k.pub}, "1.3.0", r)
	if ents, _ := os.ReadDir(dir); len(ents) != 0 {
		t.Error("an unsigned bundle wrote files")
	}
}

func TestTrustedCommentIsCovered(t *testing.T) {
	k := newKey(t, 1)
	idx := []byte("data")
	sig := string(k.minisig(idx, "version 1.2.0"))
	if _, _, err := VerifyMinisig(idx, []byte(sig), []PublicKey{k.pub}); err != nil {
		t.Fatal(err)
	}
	forged := strings.Replace(sig, "version 1.2.0", "version 9.9.9", 1)
	if _, _, err := VerifyMinisig(idx, []byte(forged), []PublicKey{k.pub}); err == nil {
		t.Error("a changed trusted comment verified")
	}
}

func TestChooseFitsTheBootEnvironment(t *testing.T) {
	a, b, c := index("1.0.0", "1.0.0", "1.4.99", files), index("1.1.0", "1.0.0", "1.4.99", files), index("2.0.0", "1.5.0", "1.9.99", files)
	if ix, ok := Choose([]Index{a, c, b}, "1.4.2", ""); !ok || ix.Version != "1.1.0" {
		t.Errorf("1.4.2 got %s", ix.Version)
	}
	if ix, ok := Choose([]Index{a, c, b}, "1.6.0", ""); !ok || ix.Version != "2.0.0" {
		t.Errorf("1.6.0 got %s", ix.Version)
	}
	if _, ok := Choose([]Index{a, b}, "1.6.0", "1.0.0"); ok {
		t.Error("an incompatible component was chosen")
	}
	// A rollback's preference wins while it fits, and only then.
	if ix, ok := Choose([]Index{a, c, b}, "1.4.2", "1.0.0"); !ok || ix.Version != "1.0.0" {
		t.Errorf("preferring 1.0.0 got %s", ix.Version)
	}
	if ix, ok := Choose([]Index{a, c, b}, "1.6.0", "1.0.0"); !ok || ix.Version != "2.0.0" {
		t.Errorf("preferring 1.0.0, which doesn't fit 1.6.0, got %s", ix.Version)
	}
	if Compare("1.10.0", "1.9.0") <= 0 {
		t.Error("versions compare as strings")
	}
}

func TestParsePublicKey(t *testing.T) {
	k := newKey(t, 3)
	raw := append(append([]byte("Ed"), k.pub.ID[:]...), k.pub.Key...)
	pk, err := ParsePublicKey("untrusted comment: minisign public key\n" + base64.StdEncoding.EncodeToString(raw))
	if err != nil || pk.ID != k.pub.ID || !bytes.Equal(pk.Key, k.pub.Key) {
		t.Fatal(err)
	}
	if _, err := ParsePublicKey("garbage"); err == nil {
		t.Error("garbage taken")
	}
}

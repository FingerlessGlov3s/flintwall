package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/pkg"
	"flintwall.org/flintwall/internal/update/sign"
)

func staticELF() []byte {
	b := make([]byte, 64+56)
	copy(b, "\x7fELF")
	b[4], b[5], b[6] = 2, 1, 1
	le := binary.LittleEndian
	le.PutUint16(b[16:], 2)
	le.PutUint16(b[18:], 62)
	le.PutUint32(b[20:], 1)
	le.PutUint64(b[32:], 64)
	le.PutUint16(b[52:], 64)
	le.PutUint16(b[54:], 56)
	le.PutUint16(b[56:], 1)
	le.PutUint32(b[64:], 1)
	return b
}

func TestKeygenPackVerify(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	os.MkdirAll(filepath.Join(src, "bin", "x86_64"), 0o755)
	os.WriteFile(filepath.Join(src, "manifest.json"), []byte(`{"name":"demo","version":"1.0.0","api-version":1,"publisher":"lab",
"description":"A test addon","processes":[{"name":"main","binary":"bin/x86_64/demo"}],"capabilities":{"network":{"ping":true}}}`), 0o644)
	os.WriteFile(filepath.Join(src, "bin", "x86_64", "demo"), staticELF(), 0o644)
	key := filepath.Join(dir, "lab")
	out := filepath.Join(dir, "demo.fwa")
	var w bytes.Buffer
	for _, args := range [][]string{
		{"keygen", "-o", key},
		{"pack", "-key", key + ".key", "-o", out, src},
	} {
		if err := run(args, &w); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
	}
	if err := run([]string{"verify", "-pub", key + ".pub", "-publisher", "lab", out}, &w); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.String(), "good: lab/demo 1.0.0") || !strings.Contains(w.String(), "asks for: ping") {
		t.Fatalf("verify said %q", w.String())
	}
	// The approval hash it prints is the one the box asks for: the capability list, signer,
	// publisher and index, not the capability list alone. Expected value built here from the
	// package's own bytes, with the capability-only hash as the control that must differ.
	pk, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := os.ReadFile(key + ".pub")
	k, _ := sign.ParsePublicKey(string(pub))
	p, err := pkg.Read(bytes.NewReader(pk), pkg.Options{Trust: &pkg.Trust{Keys: []pkg.TrustedKey{{Key: k, Publishers: []string{"lab"}}}}})
	if err != nil {
		t.Fatal(err)
	}
	ix := sha256.Sum256(p.IndexBytes)
	want := sha256.Sum256([]byte("capabilities " + p.Manifest.Capabilities.Hash() + "\nsigner " + p.Signer.KeyID + "\npublisher lab\nindex " + hex.EncodeToString(ix[:]) + "\n"))
	if !strings.Contains(w.String(), "approval hash: "+hex.EncodeToString(want[:])) {
		t.Errorf("verify printed %q, want approval hash %x", w.String(), want)
	}
	if strings.Contains(w.String(), "approval hash: "+p.Manifest.Capabilities.Hash()) {
		t.Error("verify printed the capability-only hash, which the box refuses")
	}
	// The control: the same key isn't trusted for flintwall's own publisher.
	if err := run([]string{"verify", "-pub", key + ".pub", out}, &w); err == nil {
		t.Fatal("a key trusted only as the project's verified a package of another publisher")
	}
}

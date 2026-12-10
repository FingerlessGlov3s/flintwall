package component

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

// An upload's start is checked on its first bytes (A-1881): a bundle's first member is its index of
// this format, and an image layout starts with a tar header. Each refusal has a passing file beside it.
func TestCheckHead(t *testing.T) {
	k := newKey(t, 1)
	b := bundle(t, k, index("1.2.0", "1.0.0", "1.9.99", files), files, nil)
	if done, err := CheckHead(b[:HeadMax], false); !done || err != nil {
		t.Fatalf("a bundle: %v %v", done, err)
	}
	if done, err := CheckHead(b[:100], false); done || err != nil {
		t.Fatalf("a bundle's first 100 bytes: %v %v", done, err)
	}
	if _, err := CheckHead(b[:100], true); err == nil {
		t.Fatal("a bundle that ends in its first block passes")
	}
	bad := bytes.Clone(b)
	bad[512] = 'X'
	if _, err := CheckHead(bad[:HeadMax], false); err == nil {
		t.Fatal("an index of another format passes")
	}
	var other bytes.Buffer
	w := tar.NewWriter(&other)
	w.WriteHeader(&tar.Header{Name: "oci-layout", Typeflag: tar.TypeReg, Mode: 0o644, Size: 2})
	w.Write([]byte("{}"))
	w.Close()
	if _, err := CheckHead(other.Bytes()[:HeadMax], false); err == nil {
		t.Fatal("a tar whose first member isn't INDEX passes as a bundle")
	}
	// Named otherwise, with an index's first line: the name alone refuses it.
	var named bytes.Buffer
	w = tar.NewWriter(&named)
	w.WriteHeader(&tar.Header{Name: "NOTINDEX", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(indexMagic))})
	w.Write([]byte(indexMagic))
	w.Close()
	if _, err := CheckHead(named.Bytes()[:HeadMax], false); err == nil || !strings.Contains(err.Error(), "first member") {
		t.Fatalf("a first member named otherwise: %v", err)
	}
	if done, err := CheckTarHead(other.Bytes(), false); !done || err != nil {
		t.Fatalf("a layout's tar: %v %v", done, err)
	}
	if _, err := CheckTarHead(bytes.Repeat([]byte("x"), 600), false); err == nil {
		t.Fatal("junk passes as a tar")
	}
	if _, err := CheckTarHead(make([]byte, 512), false); err == nil {
		t.Fatal("an empty tar's end block passes as a layout")
	}
}

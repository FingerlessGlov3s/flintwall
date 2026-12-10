package pkg

import (
	"archive/tar"
	"bytes"
	"errors"
	"strings"
	"testing"
)

// T-ADDON-UPLOAD-1 (A-1881): an upload's header is checked as its bytes arrive. Each refusal has a
// package that passes beside it.
func TestCheckHead(t *testing.T) {
	k, tk := keyPair(t)
	other, _ := keyPair(t)
	f, m := files(t, nil)
	signed, _ := Pack(m, f, &k)
	unsigned, _ := Pack(m, f, nil)
	byOther, _ := Pack(m, f, &other)
	trust := &Trust{Keys: []TrustedKey{tk}}
	o := Options{Trust: trust}

	// The positive control, fed a byte range at a time: undecided until the signature is whole, then
	// passed, and it agrees with Read.
	if _, err := Read(bytes.NewReader(signed), o); err != nil {
		t.Fatal(err)
	}
	decidedAt := 0
	for n := 0; n <= len(signed); n += 97 {
		done, err := CheckHead(signed[:n], o)
		if err != nil {
			t.Fatalf("a good package refused at %d bytes: %v", n, err)
		}
		if done {
			decidedAt = n
			break
		}
	}
	if decidedAt == 0 || decidedAt > HeadMax {
		t.Fatalf("a good package was decided at %d bytes (head max %d)", decidedAt, HeadMax)
	}
	if done, err := CheckHead(signed[:100], o.Final()); done || err == nil {
		t.Fatalf("a file that ends inside its index is passed as final: %v %v", done, err)
	}

	// Not a package at all: refused on the first block.
	junk := bytes.Repeat([]byte("x"), 600)
	if _, err := CheckHead(junk, o); err == nil || !strings.Contains(err.Error(), "not an addon package") {
		t.Fatalf("junk: %v", err)
	}
	// A tar whose first member isn't INDEX, though it starts as an index does: the name alone refuses it.
	var named bytes.Buffer
	w := tar.NewWriter(&named)
	w.WriteHeader(&tar.Header{Name: "NOTINDEX", Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(indexMagic))})
	w.Write([]byte(indexMagic))
	w.Close()
	if _, err := CheckHead(named.Bytes(), o); err == nil || !strings.Contains(err.Error(), "first member") {
		t.Fatalf("a first member that isn't INDEX: %v", err)
	}
	bad := bytes.Clone(signed)
	// The index's first line of another format.
	bad[block+3] = 'X'
	if _, err := CheckHead(bad[:block+10], o); err == nil || !strings.Contains(err.Error(), "format") {
		t.Fatalf("another format's index: %v", err)
	}
	// Unsigned, and signed by a key the box doesn't trust: refused once the index and what follows are
	// in, with allow-unsigned off; passed with it on.
	if _, err := CheckHead(unsigned[:min(len(unsigned), HeadMax)], o); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("unsigned: %v", err)
	}
	if done, err := CheckHead(unsigned[:min(len(unsigned), HeadMax)], Options{Trust: trust, AllowUnsigned: true}); !done || err != nil {
		t.Fatalf("unsigned with allow-unsigned: %v %v", done, err)
	}
	if _, err := CheckHead(byOther[:min(len(byOther), HeadMax)], o); !errors.Is(err, ErrUnsigned) {
		t.Fatalf("an untrusted signer: %v", err)
	}
	// A trusted key's signature over a changed index is tampering.
	bad = bytes.Clone(signed)
	i := bytes.Index(bad, []byte("publisher flintwall"))
	copy(bad[i:], "publisher flintwalk")
	if _, err := CheckHead(bad[:min(len(bad), HeadMax)], o); err == nil {
		t.Fatal("a changed index passes its signature")
	}
}

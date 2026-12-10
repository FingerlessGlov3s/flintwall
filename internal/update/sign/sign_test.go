package sign

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func key(t *testing.T) SecretKey {
	t.Helper()
	k, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignAndVerify(t *testing.T) {
	k := key(t)
	data := []byte("version=1.0.0\n")
	s, err := Sign(k, data, "flintwall-image version=1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify(data, s); err != nil {
		t.Fatalf("the control failed: %v", err)
	}
	// The prehash is BLAKE2b-512, read independently of Sign: the signature checks against it with
	// the standard library alone, and not against the data itself.
	h := blake2b.Sum512(data)
	if !ed25519.Verify(k.Public().Key, h[:], s.Sig[:]) {
		t.Error("the signature isn't over BLAKE2b-512 of the data")
	}
	if ed25519.Verify(k.Public().Key, data, s.Sig[:]) {
		t.Error("the signature is over the data itself, minisign's legacy form")
	}
	if !ed25519.Verify(k.Public().Key, append(s.Sig[:], s.Trusted...), s.Global[:]) {
		t.Error("the trusted comment's signature isn't over signature || comment")
	}

	if err := k.Public().Verify([]byte("version=1.0.1\n"), s); !errors.Is(err, ErrBadSignature) {
		t.Errorf("changed data: %v", err)
	}
	bad := s
	bad.Trusted = "flintwall-image version=9.9.9"
	if err := k.Public().Verify(data, bad); !errors.Is(err, ErrBadTrusted) {
		t.Errorf("changed trusted comment: %v", err)
	}
	other := key(t)
	if err := other.Public().Verify(data, s); !errors.Is(err, ErrWrongKey) {
		t.Errorf("another key: %v", err)
	}
	// Another key given this one's id still fails, on the signature.
	impostor := other.Public()
	impostor.ID = k.ID
	if err := impostor.Verify(data, s); !errors.Is(err, ErrBadSignature) {
		t.Errorf("another key with this id: %v", err)
	}
}

func TestTrustedCommentLimits(t *testing.T) {
	k := key(t)
	if _, err := Sign(k, nil, strings.Repeat("x", MaxTrusted)); err != nil {
		t.Errorf("at the limit: %v", err)
	}
	for _, tc := range []string{strings.Repeat("x", MaxTrusted+1), "a\nb", "a\x00b", "a\rb"} {
		if _, err := Sign(k, nil, tc); err == nil {
			t.Errorf("%q was accepted", tc)
		}
	}
}

func TestKeyFiles(t *testing.T) {
	k := key(t)
	p, err := ParsePublicKey(k.Public().File())
	if err != nil {
		t.Fatal(err)
	}
	if p.ID != k.ID || !p.Key.Equal(k.Public().Key) {
		t.Error("the public key didn't round-trip")
	}
	// minisign's layout, read independently: "Ed", the id, the key.
	raw, _ := base64.StdEncoding.DecodeString(k.Public().String())
	if len(raw) != 42 || string(raw[:2]) != "Ed" || string(raw[2:10]) != string(k.ID[:]) {
		t.Errorf("not minisign's public key layout: % x", raw[:10])
	}
	if !strings.HasPrefix(k.Public().String(), "RW") {
		t.Errorf("a minisign public key starts RW: %s", k.Public().String())
	}
	if _, err := ParsePublicKey(k.Public().String()); err != nil {
		t.Errorf("the key line alone: %v", err)
	}
	if _, err := ParsePublicKey(k.Public().String() + "\n" + k.Public().String()); err == nil {
		t.Error("two key lines were accepted")
	}
	s, err := ParseSecretKey(k.File())
	if err != nil {
		t.Fatal(err)
	}
	if s.ID != k.ID || !s.Key.Equal(k.Key) {
		t.Error("the secret key didn't round-trip")
	}
	if _, err := ParseSecretKey(strings.Replace(k.File(), "v1", "v2", 1)); err == nil {
		t.Error("another secret key format was accepted")
	}
	id, err := ParseKeyID(k.ID.String())
	if err != nil || id != k.ID {
		t.Errorf("key id round trip: %v %v", id, err)
	}
	// The id prints little-endian, as minisign does.
	var one KeyID
	one[0] = 1
	if one.String() != "0000000000000001" {
		t.Errorf("key id prints %s", one.String())
	}
}

func TestMinisig(t *testing.T) {
	k := key(t)
	data := []byte("manifest")
	s, _ := Sign(k, data, "flintwall-image version=1.0.0")
	text := s.Minisig("signature from fw-release")
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 4 || lines[2] != "trusted comment: flintwall-image version=1.0.0" {
		t.Fatalf("%q", text)
	}
	raw, _ := base64.StdEncoding.DecodeString(lines[1])
	if string(raw[:2]) != "ED" {
		t.Errorf("algorithm %q, want ED", raw[:2])
	}
	back, err := ParseMinisig(text)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Public().Verify(data, back); err != nil {
		t.Errorf("round trip: %v", err)
	}
	// The legacy form is refused.
	legacy := append([]byte("Ed"), raw[2:]...)
	lines[1] = base64.StdEncoding.EncodeToString(legacy)
	if _, err := ParseMinisig(strings.Join(lines, "\n")); err == nil || !strings.Contains(err.Error(), "legacy") {
		t.Errorf("legacy: %v", err)
	}
}

func TestSlots(t *testing.T) {
	k := key(t)
	s, _ := Sign(k, []byte("m"), "flintwall-image version=1.0.0 channel=testing")
	b, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	back, err := DecodeSlot(b[:])
	if err != nil {
		t.Fatal(err)
	}
	if back != s {
		t.Error("the slot didn't round-trip")
	}
	if _, err := DecodeSlot(make([]byte, SlotSize)); !errors.Is(err, ErrEmptySlot) {
		t.Errorf("empty slot: %v", err)
	}
	// A byte in the padding, after the trusted comment, after its signature, or in the length.
	for _, i := range []int{76 + len(s.Trusted), 427, 492, 511} {
		c := b
		c[i] = 1
		if _, err := DecodeSlot(c[:]); err == nil {
			t.Errorf("a byte at %d was accepted", i)
		}
	}
	c := b
	c[74], c[75] = 0xff, 0xff
	if _, err := DecodeSlot(c[:]); err == nil {
		t.Error("a trusted comment over the limit was accepted")
	}
	c = b
	copy(c[0:2], "XX")
	if _, err := DecodeSlot(c[:]); err == nil {
		t.Error("an unknown algorithm was accepted")
	}
}

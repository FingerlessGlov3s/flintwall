package component

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// The component is signed as images and addons are (A-340): minisign's format, Ed25519 over the
// BLAKE2b-512 hash of the data, with a trusted comment covered by a second signature. This is a
// verifier only, and the same format as the addon packages' verifier, which it's to share code
// with once both are merged (A-690).

// PublicKey is a minisign public key: an 8-byte id and an Ed25519 key.
type PublicKey struct {
	ID  [8]byte
	Key ed25519.PublicKey
}

// ParsePublicKey reads a minisign public key, the base64 line, with or without its comment line.
func ParsePublicKey(s string) (PublicKey, error) {
	var pk PublicKey
	lines := strings.Split(strings.TrimSpace(s), "\n")
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(lines[len(lines)-1]))
	if err != nil || len(raw) != 42 || string(raw[:2]) != "Ed" {
		return pk, errors.New("not a minisign Ed25519 public key")
	}
	copy(pk.ID[:], raw[2:10])
	pk.Key = ed25519.PublicKey(raw[10:])
	return pk, nil
}

// Signature is a parsed .minisig.
type Signature struct {
	KeyID   [8]byte
	Sig     []byte
	Trusted string // the trusted comment, after "trusted comment: "
	Global  []byte
}

// ParseSignature reads a .minisig: an untrusted comment, the signature, the trusted comment and
// its signature. Only the prehashed "ED" form is accepted.
func ParseSignature(b []byte) (Signature, error) {
	var s Signature
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(string(b)), "\r\n", "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "untrusted comment:") || !strings.HasPrefix(lines[2], "trusted comment: ") {
		return s, errors.New("not a minisign signature")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(raw) != 74 {
		return s, errors.New("a malformed signature line")
	}
	if string(raw[:2]) != "ED" {
		return s, fmt.Errorf("signature algorithm %q: only the prehashed ED form is accepted", raw[:2])
	}
	copy(s.KeyID[:], raw[2:10])
	s.Sig = raw[10:]
	s.Trusted = strings.TrimPrefix(lines[2], "trusted comment: ")
	if s.Global, err = base64.StdEncoding.DecodeString(lines[3]); err != nil || len(s.Global) != 64 {
		return s, errors.New("a malformed trusted comment signature")
	}
	return s, nil
}

// VerifyMinisig checks data's signature against the keys, and returns the key that made it and the
// trusted comment.
func VerifyMinisig(data, sigFile []byte, keys []PublicKey) (PublicKey, string, error) {
	s, err := ParseSignature(sigFile)
	if err != nil {
		return PublicKey{}, "", err
	}
	h := blake2b.Sum512(data)
	for _, k := range keys {
		if k.ID != s.KeyID {
			continue
		}
		if !ed25519.Verify(k.Key, h[:], s.Sig) {
			return k, "", errors.New("the signature doesn't verify")
		}
		if !ed25519.Verify(k.Key, append(bytes.Clone(s.Sig), []byte(s.Trusted)...), s.Global) {
			return k, "", errors.New("the trusted comment's signature doesn't verify")
		}
		return k, s.Trusted, nil
	}
	return PublicKey{}, "", fmt.Errorf("no trusted key has id %X", s.KeyID)
}

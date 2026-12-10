// Package sign makes and checks the signatures on releases, indexes and key-chain statements
// (A-340). They're minisign's own format: Ed25519 over a BLAKE2b-512 hash of the data (the "ED"
// form), an 8-byte key id, and a trusted comment covered by a second signature. So a release can be
// checked by hand with minisign itself, from the public key and a .minisig this package writes.
//
// Secret keys are this project's own file, not minisign's encrypted one: the pipeline's signing step
// reads them, and nothing else does. Public keys are minisign's.
package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2b"
)

// KeyID is minisign's key id: 8 bytes, chosen at random when the key is made.
type KeyID [8]byte

// String is the id as minisign prints it: the bytes as a little-endian number, in upper-case hex.
func (id KeyID) String() string { return fmt.Sprintf("%016X", binary.LittleEndian.Uint64(id[:])) }

// ParseKeyID reads an id as String prints it.
func ParseKeyID(s string) (KeyID, error) {
	var id KeyID
	var n uint64
	if len(s) != 16 {
		return id, fmt.Errorf("key id %q: must be 16 hex digits", s)
	}
	if _, err := fmt.Sscanf(s, "%016X", &n); err != nil {
		return id, fmt.Errorf("key id %q: %w", s, err)
	}
	binary.LittleEndian.PutUint64(id[:], n)
	return id, nil
}

// PublicKey is a key that checks signatures.
type PublicKey struct {
	ID  KeyID
	Key ed25519.PublicKey
}

// Fingerprint names the key itself: 16 hex digits of SHA-256 over its 32 bytes. The id is eight bytes
// whoever makes the key chooses, so two keys can carry one; this is what tells them apart.
func (k PublicKey) Fingerprint() string {
	h := sha256.Sum256(k.Key)
	return fmt.Sprintf("%X", h[:8])
}

// SecretKey signs.
type SecretKey struct {
	ID  KeyID
	Key ed25519.PrivateKey
}

const (
	pubAlg  = "Ed" // minisign's public key algorithm
	sigAlg  = "ED" // a signature over the BLAKE2b-512 hash of the data
	oldAlg  = "Ed" // minisign's legacy signature over the data itself, which this refuses
	secHead = "flintwall secret key v1"
)

// Generate makes a key pair, with a random id.
func Generate() (SecretKey, error) {
	var id KeyID
	if _, err := rand.Read(id[:]); err != nil {
		return SecretKey{}, err
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return SecretKey{}, err
	}
	return SecretKey{ID: id, Key: priv}, nil
}

// Public is the secret key's public half.
func (s SecretKey) Public() PublicKey {
	return PublicKey{ID: s.ID, Key: s.Key.Public().(ed25519.PublicKey)}
}

// File is the secret key's file. It holds the key in the clear, so it's written 0600 and lives
// wherever A-341 say signing happens.
func (s SecretKey) File() string {
	raw := append(append([]byte{}, s.ID[:]...), s.Key.Seed()...)
	return secHead + "\n" + base64.StdEncoding.EncodeToString(raw) + "\n"
}

// ParseSecretKey reads what File writes.
func ParseSecretKey(text string) (SecretKey, error) {
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(text, "\r\n", "\n")), "\n")
	if len(lines) != 2 || lines[0] != secHead {
		return SecretKey{}, errors.New("not a Flintwall secret key file")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(raw) != 8+ed25519.SeedSize {
		return SecretKey{}, errors.New("secret key file: the key is damaged")
	}
	var s SecretKey
	copy(s.ID[:], raw[:8])
	s.Key = ed25519.NewKeyFromSeed(raw[8:])
	return s, nil
}

// String is the key as minisign writes it on its second line, which is also what -P takes.
func (p PublicKey) String() string {
	raw := append(append([]byte(pubAlg), p.ID[:]...), p.Key...)
	return base64.StdEncoding.EncodeToString(raw)
}

// File is minisign's public key file.
func (p PublicKey) File() string {
	return "untrusted comment: minisign public key " + p.ID.String() + "\n" + p.String() + "\n"
}

// ParsePublicKey reads a key from minisign's file, or its key line alone.
func ParsePublicKey(text string) (PublicKey, error) {
	line := ""
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "untrusted comment:") {
			continue
		}
		if line != "" {
			return PublicKey{}, errors.New("public key: more than one key line")
		}
		line = l
	}
	raw, err := base64.StdEncoding.DecodeString(line)
	if err != nil || len(raw) != 2+8+ed25519.PublicKeySize || string(raw[:2]) != pubAlg {
		return PublicKey{}, fmt.Errorf("public key %q: not a minisign Ed25519 key", short(line))
	}
	var p PublicKey
	copy(p.ID[:], raw[2:10])
	p.Key = ed25519.PublicKey(append([]byte{}, raw[10:]...))
	return p, nil
}

func short(s string) string {
	if len(s) > 24 {
		return s[:24] + "..."
	}
	return s
}

// MaxTrusted is the longest trusted comment this package makes or accepts. minisign's own limit is
// larger, and a release's needs far less.
const MaxTrusted = 352

// Signature is one minisign signature with its trusted comment.
type Signature struct {
	ID      KeyID
	Sig     [ed25519.SignatureSize]byte
	Trusted string
	Global  [ed25519.SignatureSize]byte
}

func prehash(data []byte) []byte {
	h := blake2b.Sum512(data)
	return h[:]
}

// Sign signs data, as minisign -S -H does, with a trusted comment.
func Sign(s SecretKey, data []byte, trusted string) (Signature, error) {
	if err := checkTrusted(trusted); err != nil {
		return Signature{}, err
	}
	var out Signature
	out.ID = s.ID
	copy(out.Sig[:], ed25519.Sign(s.Key, prehash(data)))
	out.Trusted = trusted
	copy(out.Global[:], ed25519.Sign(s.Key, append(append([]byte{}, out.Sig[:]...), trusted...)))
	return out, nil
}

func checkTrusted(t string) error {
	if len(t) > MaxTrusted {
		return fmt.Errorf("trusted comment is %d bytes, over %d", len(t), MaxTrusted)
	}
	if strings.ContainsAny(t, "\r\n\x00") {
		return errors.New("trusted comment has a line break or NUL in it")
	}
	return nil
}

// Errors Verify returns, so callers can say which went wrong.
var (
	ErrWrongKey     = errors.New("signed by another key")
	ErrBadSignature = errors.New("signature doesn't match")
	ErrBadTrusted   = errors.New("trusted comment's signature doesn't match")
)

// Verify checks a signature over data, and its trusted comment.
func (p PublicKey) Verify(data []byte, s Signature) error {
	if p.ID != s.ID {
		return fmt.Errorf("%w: key %s, signature %s", ErrWrongKey, p.ID, s.ID)
	}
	if len(p.Key) != ed25519.PublicKeySize {
		return errors.New("public key has the wrong length")
	}
	if !ed25519.Verify(p.Key, prehash(data), s.Sig[:]) {
		return ErrBadSignature
	}
	if checkTrusted(s.Trusted) != nil || !ed25519.Verify(p.Key, append(append([]byte{}, s.Sig[:]...), s.Trusted...), s.Global[:]) {
		return ErrBadTrusted
	}
	return nil
}

// Minisig is the signature as minisign's .minisig file, so `minisign -Vm <file> -P <key>` checks it.
func (s Signature) Minisig(untrusted string) string {
	raw := append(append([]byte(sigAlg), s.ID[:]...), s.Sig[:]...)
	return "untrusted comment: " + strings.ReplaceAll(untrusted, "\n", " ") + "\n" +
		base64.StdEncoding.EncodeToString(raw) + "\n" +
		"trusted comment: " + s.Trusted + "\n" +
		base64.StdEncoding.EncodeToString(s.Global[:]) + "\n"
}

// ParseMinisig reads a .minisig. The legacy form, signed over the data itself, is refused, as
// minisign is removing it.
func ParseMinisig(text string) (Signature, error) {
	lines := strings.Split(strings.TrimRight(strings.ReplaceAll(text, "\r\n", "\n"), "\n"), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "untrusted comment:") || !strings.HasPrefix(lines[2], "trusted comment: ") {
		return Signature{}, errors.New("not a minisign signature: it has four lines, an untrusted comment, the signature, a trusted comment and its signature")
	}
	raw, err := base64.StdEncoding.DecodeString(lines[1])
	if err != nil || len(raw) != 2+8+ed25519.SignatureSize {
		return Signature{}, errors.New("minisign signature: the signature line is damaged")
	}
	if string(raw[:2]) == oldAlg {
		return Signature{}, errors.New("minisign signature: the legacy form, over the data itself, isn't accepted. Sign with the hashed form")
	}
	if string(raw[:2]) != sigAlg {
		return Signature{}, fmt.Errorf("minisign signature: algorithm %q isn't known", raw[:2])
	}
	var s Signature
	copy(s.ID[:], raw[2:10])
	copy(s.Sig[:], raw[10:])
	s.Trusted = strings.TrimPrefix(lines[2], "trusted comment: ")
	if err := checkTrusted(s.Trusted); err != nil {
		return Signature{}, err
	}
	g, err := base64.StdEncoding.DecodeString(lines[3])
	if err != nil || len(g) != ed25519.SignatureSize {
		return Signature{}, errors.New("minisign signature: the trusted comment's signature is damaged")
	}
	copy(s.Global[:], g)
	return s, nil
}

// SlotSize is how many bytes Encode writes, for a fixed slot in a release's header.
const SlotSize = 512

// Encode writes the signature into a fixed slot: "ED", the key id, the signature, the trusted
// comment's length and bytes, its signature at a fixed place, and zeros. An all-zero slot is empty.
func (s Signature) Encode() ([SlotSize]byte, error) {
	var b [SlotSize]byte
	if err := checkTrusted(s.Trusted); err != nil {
		return b, err
	}
	copy(b[0:2], sigAlg)
	copy(b[2:10], s.ID[:])
	copy(b[10:74], s.Sig[:])
	binary.BigEndian.PutUint16(b[74:76], uint16(len(s.Trusted)))
	copy(b[76:76+MaxTrusted], s.Trusted)
	copy(b[428:492], s.Global[:])
	return b, nil
}

// ErrEmptySlot says a slot holds no signature.
var ErrEmptySlot = errors.New("empty slot")

// DecodeSlot reads what Encode wrote. Any byte outside what a signature uses must be zero, so the
// slots carry nothing a signature doesn't cover.
func DecodeSlot(b []byte) (Signature, error) {
	if len(b) != SlotSize {
		return Signature{}, fmt.Errorf("a slot is %d bytes, not %d", len(b), SlotSize)
	}
	if bytes.Equal(b, make([]byte, SlotSize)) {
		return Signature{}, ErrEmptySlot
	}
	if string(b[0:2]) != sigAlg {
		return Signature{}, fmt.Errorf("slot: algorithm %q isn't known", b[0:2])
	}
	n := int(binary.BigEndian.Uint16(b[74:76]))
	if n > MaxTrusted {
		return Signature{}, fmt.Errorf("slot: trusted comment of %d bytes, over %d", n, MaxTrusted)
	}
	if !allZero(b[76+n:428]) || !allZero(b[492:]) {
		return Signature{}, errors.New("slot: bytes after the signature aren't zero")
	}
	var s Signature
	copy(s.ID[:], b[2:10])
	copy(s.Sig[:], b[10:74])
	s.Trusted = string(b[76 : 76+n])
	copy(s.Global[:], b[428:492])
	if err := checkTrusted(s.Trusted); err != nil {
		return Signature{}, err
	}
	return s, nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}

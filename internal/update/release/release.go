// Package release makes and checks Flintwall's release files, .fwi (A-602).
//
// The file is fixed blocks, so nothing is parsed before a signature passes:
//
//	offset 0       16 bytes     magic "FWIMG\x1a\n\0", format version (uint16, big-endian), 6 zero bytes
//	offset 16      4 x 512      signature slots, minisign's prehashed form over the manifest block
//	offset 2064    65536        key-chain block: statements, each checked on its own (package trust)
//	offset 67600   8192         manifest: key=value lines, NUL-padded
//	offset 75792   the rest     payload: a gzip of a tar (A-600), its length and SHA-256 in the manifest
//
// Open reads the first 16 bytes and refuses a magic or format it doesn't know before reading more.
// Then the slots, the key-chain block, and a signature check over the manifest block with the keys
// the box trusts. Only then is the manifest parsed. The payload is hashed whole before anything
// decompresses it.
package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"flintwall.org/flintwall/internal/update/sign"
	"flintwall.org/flintwall/internal/update/trust"
)

// The layout.
const (
	Magic          = "FWIMG\x1a\n\x00"
	Format         = 1
	HeaderSize     = 16
	SlotCount      = 4
	KeychainOffset = HeaderSize + SlotCount*sign.SlotSize
	KeychainSize   = 64 << 10
	ManifestOffset = KeychainOffset + KeychainSize
	ManifestSize   = 8 << 10
	PayloadOffset  = ManifestOffset + ManifestSize
)

// Error is a refusal with the code the core shows (M10's audit, "Error codes").
type Error struct {
	Code string
	Msg  string
}

func (e *Error) Error() string { return e.Code + ": " + e.Msg }

func fail(code, format string, a ...any) error {
	return &Error{Code: code, Msg: fmt.Sprintf(format, a...)}
}

// Codes.
const (
	ErrFormat   = "E-UPDATE-FORMAT"
	ErrSig      = "E-UPDATE-SIG"
	ErrKey      = "E-UPDATE-KEY"
	ErrArch     = "E-UPDATE-ARCH"
	ErrPayload  = "E-UPDATE-PAYLOAD"
	ErrManifest = "E-UPDATE-MANIFEST"
)

// Code returns an error's code, or empty.
func Code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	return ""
}

// Header is the file's fixed part, read and checked.
type Header struct {
	Format        int
	Slots         []sign.Signature
	Keychain      []trust.Statement
	KeychainBlock []byte
	ManifestBlock []byte
	Manifest      *Manifest
	// Signer is the key whose signature passed.
	Signer trust.Key
	// ChainErr is set when the file's key-chain statements stopped short. The file may still pass,
	// signed by a key the box already trusted.
	ChainErr error
}

// Pack writes a release. The payload is hashed first, so its length and hash are in the manifest
// before anything is signed, and each signer signs the same manifest block.
func Pack(w io.Writer, m *Manifest, chain []trust.Statement, payload io.ReadSeeker, signers []sign.SecretKey) error {
	if len(signers) == 0 || len(signers) > SlotCount {
		return fmt.Errorf("a release has 1 to %d signatures, not %d", SlotCount, len(signers))
	}
	h := sha256.New()
	n, err := io.Copy(h, payload)
	if err != nil {
		return err
	}
	if _, err := payload.Seek(0, io.SeekStart); err != nil {
		return err
	}
	m.PayloadSize, m.PayloadSHA256 = n, hex.EncodeToString(h.Sum(nil))
	chainText, err := trust.EncodeChain(chain)
	if err != nil {
		return err
	}
	if len(chainText) > KeychainSize {
		return fmt.Errorf("the key chain is %d bytes, over the block's %d", len(chainText), KeychainSize)
	}
	kc := make([]byte, KeychainSize)
	copy(kc, chainText)
	sum := sha256.Sum256(kc)
	m.KeychainSHA256 = hex.EncodeToString(sum[:])
	text := m.Encode()
	if len(text) > ManifestSize {
		return fmt.Errorf("the manifest is %d bytes, over the block's %d", len(text), ManifestSize)
	}
	if _, err := ParseManifest(text); err != nil {
		return fmt.Errorf("the manifest wouldn't be read back: %w", err)
	}
	mb := make([]byte, ManifestSize)
	copy(mb, text)
	head := make([]byte, PayloadOffset)
	copy(head, Magic)
	binary.BigEndian.PutUint16(head[8:10], Format)
	for i, sk := range signers {
		sig, err := sign.Sign(sk, mb, m.TrustedComment())
		if err != nil {
			return err
		}
		slot, err := sig.Encode()
		if err != nil {
			return err
		}
		copy(head[HeaderSize+i*sign.SlotSize:], slot[:])
	}
	copy(head[KeychainOffset:], kc)
	copy(head[ManifestOffset:], mb)
	if _, err := w.Write(head); err != nil {
		return err
	}
	_, err = io.Copy(w, payload)
	return err
}

// ReadFormat reads only the first 16 bytes, and refuses what this build can't read. It's all a
// partial upload or download needs to be refused early.
func ReadFormat(first []byte) (int, error) {
	if len(first) < HeaderSize {
		return 0, fail(ErrFormat, "the file is %d bytes, shorter than a release's first block", len(first))
	}
	if string(first[:8]) != Magic {
		return 0, fail(ErrFormat, "not a Flintwall release: it doesn't start with the release magic")
	}
	v := int(binary.BigEndian.Uint16(first[8:10]))
	if v != Format {
		return v, fail(ErrFormat, "release format %d, and this version reads format %d. Install the stepping-stone release the index names first", v, Format)
	}
	for _, b := range first[10:HeaderSize] {
		if b != 0 {
			return v, fail(ErrFormat, "the first block's reserved bytes aren't zero")
		}
	}
	return v, nil
}

// Open reads and checks the fixed part: format, signatures, key chain and manifest. set is what the
// box trusts, and the file's key-chain statements are walked on it first, so a key introduced since
// the box's last update can sign. The caller keeps set.Applied. It doesn't read the payload: Payload
// does that.
func Open(r io.ReaderAt, set *trust.Set) (*Header, error) {
	first := make([]byte, HeaderSize)
	if _, err := r.ReadAt(first, 0); err != nil {
		return nil, fail(ErrFormat, "reading the first block: %v", err)
	}
	f, err := ReadFormat(first)
	if err != nil {
		return nil, err
	}
	head := make([]byte, PayloadOffset)
	if n, err := r.ReadAt(head, 0); n != PayloadOffset {
		return nil, fail(ErrFormat, "the file ends at %d bytes, inside its fixed blocks, which end at %d: %v", n, PayloadOffset, err)
	}
	h := &Header{Format: f}
	for i := 0; i < SlotCount; i++ {
		s, err := sign.DecodeSlot(head[HeaderSize+i*sign.SlotSize : HeaderSize+(i+1)*sign.SlotSize])
		if errors.Is(err, sign.ErrEmptySlot) {
			continue
		}
		if err != nil {
			return nil, fail(ErrFormat, "signature slot %d: %v", i+1, err)
		}
		h.Slots = append(h.Slots, s)
	}
	if len(h.Slots) == 0 {
		return nil, fail(ErrSig, "the file isn't signed")
	}
	h.KeychainBlock = head[KeychainOffset:ManifestOffset]
	chainText := bytes.TrimRight(h.KeychainBlock, "\x00")
	if bytes.IndexByte(chainText, 0) >= 0 {
		return nil, fail(ErrFormat, "the key-chain block has a NUL inside its text")
	}
	if h.Keychain, err = trust.ParseChain(string(chainText)); err != nil {
		return nil, fail(ErrFormat, "the key-chain block: %v", err)
	}
	if len(h.Keychain) > 0 {
		h.ChainErr = set.Walk(h.Keychain)
	}
	h.ManifestBlock = head[ManifestOffset:PayloadOffset]

	var tried []string
	var good *sign.Signature
	for i := range h.Slots {
		s := h.Slots[i]
		k, ok := set.Lookup(s.ID)
		switch {
		case !ok:
			if n, gone := set.Revoked(s.ID); gone {
				tried = append(tried, fmt.Sprintf("key %s was revoked by key-chain statement %d", s.ID, n))
			} else {
				tried = append(tried, fmt.Sprintf("key %s isn't trusted here", s.ID))
			}
		case !k.Can(trust.RoleImage, "testing") && !k.Can(trust.RoleImage, "stable"):
			tried = append(tried, fmt.Sprintf("key %s may not sign images", s.ID))
		default:
			if err := k.Public.Verify(h.ManifestBlock, s); err != nil {
				tried = append(tried, fmt.Sprintf("key %s: %v", s.ID, err))
				continue
			}
			if good == nil {
				good, h.Signer = &h.Slots[i], k
			}
		}
	}
	if good == nil {
		code := ErrKey
		for _, s := range h.Slots {
			if k, ok := set.Lookup(s.ID); ok && (k.Can(trust.RoleImage, "testing") || k.Can(trust.RoleImage, "stable")) {
				code = ErrSig
			}
		}
		msg := fmt.Sprintf("no signature from a trusted key passed: %s", join(tried))
		if h.ChainErr != nil {
			msg += fmt.Sprintf(". The file's key chain stopped: %v", h.ChainErr)
		}
		return nil, fail(code, "%s", msg)
	}
	// From here the manifest block is the signer's.
	if h.Manifest, err = ParseManifest(h.ManifestBlock); err != nil {
		return nil, fail(ErrManifest, "%v", err)
	}
	m := h.Manifest
	if good.Trusted != m.TrustedComment() {
		return nil, fail(ErrSig, "the signature's trusted comment %q doesn't describe this manifest, %q", good.Trusted, m.TrustedComment())
	}
	if !h.Signer.Can(trust.RoleImage, m.Channel) {
		return nil, fail(ErrKey, "key %s (%s) may sign %v images, and this one is %s", h.Signer.Public.ID, h.Signer.Source, h.Signer.Channels, m.Channel)
	}
	sum := sha256.Sum256(h.KeychainBlock)
	if hex.EncodeToString(sum[:]) != m.KeychainSHA256 {
		return nil, fail(ErrSig, "the key-chain block isn't the one the manifest was signed with")
	}
	if m.Product != "flintwall" {
		return nil, fail(ErrManifest, "product %q isn't a Flintwall image", m.Product)
	}
	return h, nil
}

func join(s []string) string {
	var b bytes.Buffer
	for i, x := range s {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(x)
	}
	return b.String()
}

// CheckArch refuses an image for another architecture.
func (h *Header) CheckArch(arch string) error {
	if h.Manifest.Arch != arch {
		return fail(ErrArch, "the image is for %s, and this box is %s", h.Manifest.Arch, arch)
	}
	return nil
}

// Payload checks the payload whole: its length, exactly, and its SHA-256, before anything opens it.
// size is the file's length.
func (h *Header) Payload(r io.ReaderAt, size int64) error {
	want := h.Manifest.PayloadSize
	if got := size - PayloadOffset; got != want {
		if got < want {
			return fail(ErrPayload, "the payload is %d bytes and the manifest says %d: the file is cut short", got, want)
		}
		return fail(ErrPayload, "the payload is %d bytes and the manifest says %d: there's something after it", got, want)
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, io.NewSectionReader(r, PayloadOffset, want)); err != nil {
		return fail(ErrPayload, "reading the payload: %v", err)
	}
	if hex.EncodeToString(sum.Sum(nil)) != h.Manifest.PayloadSHA256 {
		return fail(ErrPayload, "the payload's SHA-256 isn't the manifest's: the file is damaged or changed")
	}
	return nil
}

// PayloadReader is the payload, for extraction once Payload has passed.
func PayloadReader(r io.ReaderAt, m *Manifest) io.Reader {
	return io.NewSectionReader(r, PayloadOffset, m.PayloadSize)
}

// Minisig writes the manifest block and a .minisig for each signature, so a release can be
// checked by hand: minisign -Vm <manifest> -P <key> -x <minisig>. The manifest then gives the
// payload's SHA-256, which sha256sum checks against the bytes from PayloadOffset on.
func (h *Header) Minisig() (manifest []byte, sigs []string) {
	for _, s := range h.Slots {
		sigs = append(sigs, s.Minisig("signature of a Flintwall release manifest, key "+s.ID.String()))
	}
	return h.ManifestBlock, sigs
}

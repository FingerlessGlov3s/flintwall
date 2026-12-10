// Package sign verifies container image signatures (A-405): key-based signatures in the
// cosign-compatible simple-signing form, ECDSA P-256 or Ed25519, checked offline against the
// registry's trusted keys with no transparency log. A signature is a manifest whose layers are
// simple-signing payloads, each with its signature in an annotation, found by the signature tag
// sha256-<hex>.sig or as an OCI 1.1 referrer of the image. The payload names the digest it signs,
// which must be the pinned digest or the platform manifest's, and the repository it was signed for.
// cosign 3's default, the Sigstore bundle form, is verified too, with the same keys (bundle.go).
package sign

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/container/image"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// Media types and annotations of the signature form.
const (
	PayloadType   = "application/vnd.dev.cosign.simplesigning.v1+json"
	SigAnnotation = "dev.cosignproject.cosign/signature"
	ArtifactType  = "application/vnd.dev.cosign.artifact.sig.v1+json"
	payloadKind   = "cosign container image signature"
	// MaxPayload bounds a payload, which is read whole.
	MaxPayload = 64 << 10
)

// Tag is the signature tag for a digest: sha256-<hex>.sig.
func Tag(digest string) string { return strings.Replace(digest, ":", "-", 1) + ".sig" }

// Key is a trusted key and its fingerprint.
type Key struct {
	Fingerprint string
	pub         any
}

// Keys reads a registry's trusted-key values, as the schema stores them.
func Keys(stored []string) ([]Key, error) {
	var out []Key
	for _, s := range stored {
		der, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			return nil, err
		}
		pub, err := ct.ParsePublicKey(der)
		if err != nil {
			return nil, err
		}
		out = append(out, Key{Fingerprint: ct.KeyFingerprint(s), pub: pub})
	}
	return out, nil
}

// Candidate is one payload with its signature, as found in a signature manifest: the simple-signing
// form's, or a Sigstore bundle.
type Candidate struct {
	Payload   []byte // checked against its layer's digest by the caller
	Signature string // base64, from the annotation
	// Bundle is a Sigstore bundle, checked against its layer's digest by the caller, in place of
	// Payload and Signature: its DSSE envelope carries both (M13-7).
	Bundle []byte
}

// Payload is the simple-signing document.
type Payload struct {
	Critical struct {
		Identity struct {
			DockerReference string `json:"docker-reference"`
		} `json:"identity"`
		Image struct {
			DockerManifestDigest string `json:"docker-manifest-digest"`
		} `json:"image"`
		Type string `json:"type"`
	} `json:"critical"`
	Optional map[string]any `json:"optional"`
}

// State is a verification's outcome, as /container/image's signature-state shows it.
type State string

// States.
const (
	Verified    State = "verified"
	Unsigned    State = "unsigned"
	Invalid     State = "invalid"
	NotRequired State = "not-required"
)

// Result is what verification found.
type Result struct {
	State    State
	SignedBy string // the matching key's fingerprint
	Why      string // for unsigned and invalid
}

// Subject is what a signature must be for.
type Subject struct {
	Repository string   // registry host and repository, as the reference has them
	Digests    []string // the pinned digest, and the platform manifest's when it's an index
}

// Verify checks candidates against keys. One good signature from a trusted key naming the subject
// verifies. With none, the result says why, and policy decides what that means.
func Verify(cands []Candidate, keys []Key, sub Subject) Result {
	if len(cands) == 0 {
		return Result{State: Unsigned, Why: "no signature was found for " + strings.Join(sub.Digests, " or ")}
	}
	why := ""
	for _, c := range cands {
		if c.Bundle != nil {
			k, err := checkBundle(c.Bundle, keys, sub)
			if err != nil {
				why = err.Error()
				continue
			}
			return Result{State: Verified, SignedBy: k.Fingerprint}
		}
		k, err := checkSig(c, keys)
		if err != nil {
			why = err.Error()
			continue
		}
		if err := checkPayload(c.Payload, sub); err != nil {
			why = err.Error()
			continue
		}
		return Result{State: Verified, SignedBy: k.Fingerprint}
	}
	return Result{State: Invalid, Why: why}
}

func checkSig(c Candidate, keys []Key) (Key, error) {
	if len(c.Payload) > MaxPayload {
		return Key{}, errors.New("a payload too big to be a signature")
	}
	sig, err := base64.StdEncoding.DecodeString(c.Signature)
	if err != nil || len(sig) == 0 {
		return Key{}, errors.New("a signature that isn't base64")
	}
	return byKey(c.Payload, sig, keys)
}

// byKey finds the trusted key that made sig over msg.
func byKey(msg, sig []byte, keys []Key) (Key, error) {
	for _, k := range keys {
		switch pub := k.pub.(type) {
		case *ecdsa.PublicKey:
			h := sha256.Sum256(msg)
			if ecdsa.VerifyASN1(pub, h[:], sig) {
				return k, nil
			}
		case ed25519.PublicKey:
			if ed25519.Verify(pub, msg, sig) {
				return k, nil
			}
		}
	}
	return Key{}, errors.New("no trusted key made this signature")
}

func checkPayload(b []byte, sub Subject) error {
	var p Payload
	if err := json.Unmarshal(b, &p); err != nil {
		return fmt.Errorf("a signed payload that isn't simple-signing JSON: %w", err)
	}
	if p.Critical.Type != payloadKind {
		return fmt.Errorf("a signed payload of type %q", p.Critical.Type)
	}
	d := p.Critical.Image.DockerManifestDigest
	if !slices.Contains(sub.Digests, d) {
		return fmt.Errorf("a good signature for %s, which isn't this image", d)
	}
	// The repository it was signed for, whatever host served it, so a mirror's name still verifies,
	// and a signature copied from another repository doesn't (A-686).
	if repoOf(p.Critical.Identity.DockerReference) != repoOf(sub.Repository) {
		return fmt.Errorf("a good signature for repository %q, not %q", p.Critical.Identity.DockerReference, sub.Repository)
	}
	return nil
}

// repoOf is a reference's repository without its host, tag or digest.
func repoOf(ref string) string {
	if i := strings.IndexAny(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if r, ok := ct.ParseRef(ref); ok {
		return r.Repository
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	if host, rest, ok := strings.Cut(ref, "/"); ok && (strings.Contains(host, ".") || strings.Contains(host, ":")) {
		return rest
	}
	return ref
}

// Decide applies a registry's signature-policy to a result: whether the image may be used.
func Decide(policy string, r Result) (Result, error) {
	switch policy {
	case "none":
		if r.State != Verified {
			r.State = NotRequired
		}
		return r, nil
	case "warn":
		return r, nil
	}
	if r.State != Verified {
		return r, fmt.Errorf("E-CT-11: signature-policy=require and the signature is %s: %s", r.State, r.Why)
	}
	return r, nil
}

// Admit says whether an image already in the store may run now under its registry's policy (see
// ct.AdmitSignature, which the core uses too without linking this package).
func Admit(policy string, trusted []string, state State, signedBy string) error {
	return ct.AdmitSignature(policy, trusted, string(state), signedBy)
}

// FromManifest takes a signature manifest's candidates: each simple-signing layer, its payload
// fetched and checked against the layer's digest, with the signature from its annotation.
func FromManifest(m image.Manifest, fetch func(image.Descriptor) ([]byte, error)) ([]Candidate, error) {
	var out []Candidate
	for _, l := range m.Layers {
		if IsBundle(l.MediaType) {
			if l.Size > MaxPayload {
				return nil, fmt.Errorf("signature bundle %s is too big", l.Digest)
			}
			b, err := fetch(l)
			if err != nil {
				return nil, err
			}
			if err := image.Check(b, l.Digest); err != nil {
				return nil, err
			}
			out = append(out, Candidate{Bundle: b})
			continue
		}
		sig, ok := l.Annotations[SigAnnotation]
		if l.MediaType != PayloadType || !ok {
			continue
		}
		if l.Size > MaxPayload {
			return nil, fmt.Errorf("signature payload %s is too big", l.Digest)
		}
		b, err := fetch(l)
		if err != nil {
			return nil, err
		}
		if err := image.Check(b, l.Digest); err != nil {
			return nil, err
		}
		out = append(out, Candidate{Payload: b, Signature: sig})
	}
	return out, nil
}

// Referrers picks the signature manifests from a referrers index: the simple-signing form's and
// bundles. A registry's referrers API reports a manifest's own artifactType. The referrers tag's index
// may carry its config's media type instead, the empty one (met on the lab with a registry without the
// API), so those are taken too, and FromManifest takes only the layers it knows.
func Referrers(ix image.Index) []image.Descriptor {
	var out []image.Descriptor
	for _, d := range ix.Manifests {
		if d.MediaType != image.OCIManifest {
			continue
		}
		if d.ArtifactType == ArtifactType || IsBundle(d.ArtifactType) || d.ArtifactType == emptyType {
			out = append(out, d)
		}
	}
	return out
}

// emptyType is the OCI empty descriptor's media type, an artifact's config.
const emptyType = "application/vnd.oci.empty.v1+json"

// MaxReferrers bounds the signature manifests read for one digest.
const MaxReferrers = 16

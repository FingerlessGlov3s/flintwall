package sign

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/image"
)

var (
	pinned   = "sha256:" + strings.Repeat("a1", 32)
	platform = "sha256:" + strings.Repeat("b2", 32)
	sub      = Subject{Repository: "registry.example.org/apps/web", Digests: []string{pinned, platform}}
)

type signer struct {
	stored string
	sign   func([]byte) []byte
}

func p256(t *testing.T) signer {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	return signer{base64.StdEncoding.EncodeToString(der), func(b []byte) []byte {
		h := sha256.Sum256(b)
		s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
		return s
	}}
}

func ed(t *testing.T) signer {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return signer{base64.StdEncoding.EncodeToString(der), func(b []byte) []byte { return ed25519.Sign(priv, b) }}
}

func payload(ref, digest string) []byte {
	var p Payload
	p.Critical.Identity.DockerReference = ref
	p.Critical.Image.DockerManifestDigest = digest
	p.Critical.Type = "cosign container image signature"
	b, _ := json.Marshal(p)
	return b
}

func cand(s signer, b []byte) Candidate {
	return Candidate{Payload: b, Signature: base64.StdEncoding.EncodeToString(s.sign(b))}
}

func keys(t *testing.T, ss ...signer) []Key {
	var stored []string
	for _, s := range ss {
		stored = append(stored, s.stored)
	}
	k, err := Keys(stored)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// T-CT-5's logic: the signed image verifies, which is the control, and each fault is refused.
func TestVerify(t *testing.T) {
	good, other := p256(t), p256(t)
	edKey := ed(t)
	ref := "registry.example.org/apps/web"
	tampered := cand(good, payload(ref, pinned))
	tampered.Payload = payload(ref+"x", pinned)
	cases := []struct {
		name  string
		cands []Candidate
		keys  []Key
		want  State
	}{
		{"P-256, the control", []Candidate{cand(good, payload(ref, pinned))}, keys(t, good), Verified},
		{"Ed25519, the control", []Candidate{cand(edKey, payload(ref, pinned))}, keys(t, edKey), Verified},
		{"the platform manifest's digest", []Candidate{cand(good, payload(ref, platform))}, keys(t, good), Verified},
		{"another host for the repository", []Candidate{cand(good, payload("mirror.example.org/apps/web", pinned))}, keys(t, good), Verified},
		{"one good among bad", []Candidate{cand(other, payload(ref, pinned)), cand(good, payload(ref, pinned))}, keys(t, good), Verified},
		{"rotation: either key", []Candidate{cand(other, payload(ref, pinned))}, keys(t, good, other), Verified},
		{"unsigned", nil, keys(t, good), Unsigned},
		{"wrong key", []Candidate{cand(other, payload(ref, pinned))}, keys(t, good), Invalid},
		{"tampered payload", []Candidate{tampered}, keys(t, good), Invalid},
		{"another digest", []Candidate{cand(good, payload(ref, "sha256:"+strings.Repeat("cc", 32)))}, keys(t, good), Invalid},
		{"another repository", []Candidate{cand(good, payload("registry.example.org/apps/evil", pinned))}, keys(t, good), Invalid},
		{"another payload type", []Candidate{cand(good, []byte(`{"critical":{"type":"something else","image":{"docker-manifest-digest":"`+pinned+`"},"identity":{"docker-reference":"`+ref+`"}}}`))}, keys(t, good), Invalid},
		{"not base64", []Candidate{{Payload: payload(ref, pinned), Signature: "!!"}}, keys(t, good), Invalid},
		{"no keys", []Candidate{cand(good, payload(ref, pinned))}, nil, Invalid},
		{"Ed25519 signature under a P-256 key", []Candidate{cand(edKey, payload(ref, pinned))}, keys(t, good), Invalid},
	}
	for _, c := range cases {
		r := Verify(c.cands, c.keys, sub)
		if r.State != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, r.State, r.Why, c.want)
		}
		if r.State == Verified && !strings.HasPrefix(r.SignedBy, "sha256:") {
			t.Errorf("%s: signed-by %q", c.name, r.SignedBy)
		}
	}
}

func TestPolicy(t *testing.T) {
	bad := Result{State: Invalid, Why: "x"}
	if _, err := Decide("require", bad); err == nil || !strings.Contains(err.Error(), "E-CT-11") {
		t.Errorf("require took an invalid signature: %v", err)
	}
	if _, err := Decide("require", Result{State: Unsigned}); err == nil {
		t.Error("require took an unsigned image")
	}
	if _, err := Decide("require", Result{State: Verified}); err != nil {
		t.Error(err)
	}
	if r, err := Decide("warn", bad); err != nil || r.State != Invalid {
		t.Errorf("warn: %v %s", err, r.State)
	}
	if r, _ := Decide("none", Result{State: Unsigned}); r.State != NotRequired {
		t.Errorf("none: %s", r.State)
	}
}

func TestTagAndReferrers(t *testing.T) {
	if Tag(pinned) != "sha256-"+strings.Repeat("a1", 32)+".sig" {
		t.Error(Tag(pinned))
	}
	ix := image.Index{Manifests: []image.Descriptor{
		{MediaType: image.OCIManifest, ArtifactType: ArtifactType, Digest: "sha256:1"},
		{MediaType: image.OCIManifest, ArtifactType: "application/vnd.example.sbom", Digest: "sha256:2"},
	}}
	if r := Referrers(ix); len(r) != 1 || r[0].Digest != "sha256:1" {
		t.Errorf("referrers %v", r)
	}
}

func TestFromManifestChecksPayloads(t *testing.T) {
	s := p256(t)
	b := payload("registry.example.org/apps/web", pinned)
	sig := base64.StdEncoding.EncodeToString(s.sign(b))
	m := image.Manifest{Layers: []image.Descriptor{
		{MediaType: PayloadType, Digest: image.Digest(b), Size: int64(len(b)), Annotations: map[string]string{SigAnnotation: sig}},
		{MediaType: "application/octet-stream", Digest: "sha256:x"},
	}}
	c, err := FromManifest(m, func(image.Descriptor) ([]byte, error) { return b, nil })
	if err != nil || len(c) != 1 || Verify(c, keys(t, s), sub).State != Verified {
		t.Fatalf("%v %d", err, len(c))
	}
	if _, err := FromManifest(m, func(image.Descriptor) ([]byte, error) { return append(b, ' '), nil }); err == nil {
		t.Error("a payload that isn't its layer's digest was taken")
	}
}

// An image already in the store runs under the registry's policy as it is now. require needs a
// verified record from a key still trusted; every other policy admits. The controls are the admitted cases.
func TestAdmit(t *testing.T) {
	keys := []string{"sha256:aa", "sha256:bb"}
	for _, c := range []struct {
		name, policy string
		trusted      []string
		state        State
		by           string
		ok           bool
	}{
		{"verified by a trusted key (control)", "require", keys, Verified, "sha256:bb", true},
		{"unsigned, policy relaxed since the pull (control)", "warn", keys, Unsigned, "", true},
		{"no signature check at all (control)", "none", nil, NotRequired, "", true},
		{"no registry row (control)", "", nil, Unsigned, "", true},
		{"pulled under warn, unsigned, now require", "require", keys, Unsigned, "", false},
		{"unsigned, with a signer named in the record", "require", keys, Unsigned, "sha256:aa", false},
		{"pulled under none, now require", "require", keys, NotRequired, "", false},
		{"invalid signature kept under warn", "require", keys, Invalid, "", false},
		{"no state in the record", "require", keys, "", "", false},
		{"signed by a key removed since", "require", []string{"sha256:aa"}, Verified, "sha256:bb", false},
		{"every key removed", "require", nil, Verified, "sha256:bb", false},
	} {
		err := Admit(c.policy, c.trusted, c.state, c.by)
		if (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
		if err != nil && !strings.Contains(err.Error(), "E-CT-11") {
			t.Errorf("%s: the refusal carries no code: %v", c.name, err)
		}
	}
}

package sign

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/image"
)

// statementFor is an in-toto statement as cosign 3 writes one for sign: the digest only, no name (as
// met on the lab), unless one is given.
func statementFor(digest, name, predicate string) []byte {
	subj := map[string]any{"digest": map[string]string{"sha256": strings.TrimPrefix(digest, "sha256:")}, "annotations": map[string]any{}}
	if name != "" {
		subj["name"] = name
	}
	b, _ := json.Marshal(map[string]any{"_type": "https://in-toto.io/Statement/v1", "subject": []any{subj}, "predicateType": predicate, "predicate": map[string]any{}})
	return b
}

// bundleOf signs a statement into a key-based bundle, laid out as cosign 3.0.6's.
func bundleOf(s signer, body []byte, tune ...func(env map[string]any, doc map[string]any)) []byte {
	env := map[string]any{"payload": base64.StdEncoding.EncodeToString(body), "payloadType": inTotoType,
		"signatures": []any{map[string]any{"sig": base64.StdEncoding.EncodeToString(s.sign(pae(inTotoType, body)))}}}
	doc := map[string]any{"mediaType": BundleType, "verificationMaterial": map[string]any{"publicKey": map[string]any{"hint": "x"}}, "dsseEnvelope": env}
	for _, f := range tune {
		f(env, doc)
	}
	b, _ := json.Marshal(doc)
	return b
}

// M13-7: cosign 3's default form verifies with the registry's key, and each fault is refused, each with
// the control beside it.
func TestVerifyBundle(t *testing.T) {
	good, other := p256(t), p256(t)
	edKey := ed(t)
	ok := statementFor(pinned, "", signPredicate)
	tampered := bundleOf(good, ok, func(env, _ map[string]any) {
		env["payload"] = base64.StdEncoding.EncodeToString(statementFor("sha256:"+strings.Repeat("cc", 32), "", signPredicate))
	})
	cases := []struct {
		name   string
		bundle []byte
		keys   []Key
		want   State
	}{
		{"P-256, the control", bundleOf(good, ok), keys(t, good), Verified},
		{"Ed25519, the control", bundleOf(edKey, ok), keys(t, edKey), Verified},
		{"the platform manifest's digest", bundleOf(good, statementFor(platform, "", signPredicate)), keys(t, good), Verified},
		{"a subject named for this repository", bundleOf(good, statementFor(pinned, "registry.example.org/apps/web", signPredicate)), keys(t, good), Verified},
		{"rotation: either key", bundleOf(other, ok), keys(t, good, other), Verified},
		{"wrong key", bundleOf(other, ok), keys(t, good), Invalid},
		{"tampered statement", tampered, keys(t, good), Invalid},
		{"another digest", bundleOf(good, statementFor("sha256:"+strings.Repeat("cc", 32), "", signPredicate)), keys(t, good), Invalid},
		{"a subject named for another repository", bundleOf(good, statementFor(pinned, "registry.example.org/apps/evil", signPredicate)), keys(t, good), Invalid},
		{"another predicate", bundleOf(good, statementFor(pinned, "", "https://slsa.dev/provenance/v1")), keys(t, good), Invalid},
		{"signed over the payload, not DSSE's encoding", bundleOf(good, ok, func(env, _ map[string]any) {
			env["signatures"] = []any{map[string]any{"sig": base64.StdEncoding.EncodeToString(good.sign(ok))}}
		}), keys(t, good), Invalid},
		{"another payload type", bundleOf(good, ok, func(env, _ map[string]any) { env["payloadType"] = "application/json" }), keys(t, good), Invalid},
		{"another bundle type", bundleOf(good, ok, func(_, doc map[string]any) { doc["mediaType"] = "application/json" }), keys(t, good), Invalid},
		{"a message signature", bundleOf(good, ok, func(_, doc map[string]any) {
			delete(doc, "dsseEnvelope")
			doc["messageSignature"] = map[string]any{"messageDigest": map[string]any{"algorithm": "SHA2_256", "digest": "x"}, "signature": "x"}
		}), keys(t, good), Invalid},
		{"no signature", bundleOf(good, ok, func(env, _ map[string]any) { env["signatures"] = []any{} }), keys(t, good), Invalid},
		{"Ed25519 signature under a P-256 key", bundleOf(edKey, ok), keys(t, good), Invalid},
	}
	for _, c := range cases {
		r := Verify([]Candidate{{Bundle: c.bundle}}, c.keys, sub)
		if r.State != c.want {
			t.Errorf("%s: %s (%s), want %s", c.name, r.State, r.Why, c.want)
		}
	}
}

// The bundle layer is taken from a manifest and checked against its digest; the referrers tag's index,
// whose entries carry the empty type, is read.
func TestBundleFromManifestAndReferrers(t *testing.T) {
	s := p256(t)
	b := bundleOf(s, statementFor(pinned, "", signPredicate))
	m := image.Manifest{ArtifactType: BundleType, Layers: []image.Descriptor{{MediaType: BundleType, Digest: image.Digest(b), Size: int64(len(b))}}}
	c, err := FromManifest(m, func(image.Descriptor) ([]byte, error) { return b, nil })
	if err != nil || len(c) != 1 || Verify(c, keys(t, s), sub).State != Verified {
		t.Fatalf("the control: %v %d", err, len(c))
	}
	if _, err := FromManifest(m, func(image.Descriptor) ([]byte, error) { return append(b, ' '), nil }); err == nil {
		t.Error("a bundle that isn't its layer's digest was taken")
	}
	ix := image.Index{Manifests: []image.Descriptor{
		{MediaType: image.OCIManifest, ArtifactType: emptyType, Digest: "sha256:1"},
		{MediaType: image.OCIManifest, ArtifactType: BundleType, Digest: "sha256:2"},
		{MediaType: image.OCIManifest, ArtifactType: "application/vnd.example.sbom", Digest: "sha256:3"},
	}}
	if r := Referrers(ix); len(r) != 2 || r[0].Digest != "sha256:1" || r[1].Digest != "sha256:2" {
		t.Errorf("referrers %v", r)
	}
	if ReferrersTag(pinned) != "sha256-"+strings.Repeat("a1", 32) {
		t.Error(ReferrersTag(pinned))
	}
}

// DSSE's pre-authentication encoding, as its specification gives it.
func TestPAE(t *testing.T) {
	if got := string(pae("http://example.com/HelloWorld", []byte("hello world"))); got != "DSSEv1 29 http://example.com/HelloWorld 11 hello world" {
		t.Error(got)
	}
}

package pull

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/container/image"
	"flintwall.org/flintwall/internal/container/layer"
	"flintwall.org/flintwall/internal/container/registry"
	"flintwall.org/flintwall/internal/container/sign"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// mem is a registry's repository in memory.
type mem struct {
	blobs     map[string][]byte
	tags      map[string]string
	fetched   []string // blobs read, in order
	referrers map[string]image.Index
}

func (m *mem) put(b []byte) string { d := image.Digest(b); m.blobs[d] = b; return d }

func (m *mem) Manifest(_ context.Context, ref string) ([]byte, string, string, error) {
	d := ref
	if !strings.HasPrefix(ref, "sha256:") {
		d = m.tags[ref]
	}
	b, ok := m.blobs[d]
	if !ok {
		return nil, "", "", registry.ErrNotFound
	}
	mt, err := image.Kind(b, "")
	return b, mt, d, err
}

func (m *mem) Blob(_ context.Context, d string, w io.Writer, max int64) (int64, error) {
	m.fetched = append(m.fetched, d)
	b, ok := m.blobs[d]
	if !ok {
		return 0, registry.ErrNotFound
	}
	if int64(len(b)) > max {
		return 0, fmt.Errorf("over")
	}
	n, err := w.Write(b)
	return int64(n), err
}

func (m *mem) Referrers(_ context.Context, d string) (image.Index, error) { return m.referrers[d], nil }

type built struct {
	repo           *mem
	index, layerDg string
	key            *ecdsa.PrivateKey
	keys           []sign.Key
}

func gz(b []byte) []byte {
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	w.Write(b)
	w.Close()
	return z.Bytes()
}

func tarOf(files map[string]string) []byte {
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for n, c := range files {
		w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(c))})
		w.Write([]byte(c))
	}
	w.Close()
	return b.Bytes()
}

func js(v any) []byte { b, _ := json.Marshal(v); return b }

// build makes a signed image: an index naming a linux/amd64 manifest of one layer, and a signature
// at the index's signature tag.
func build(t *testing.T, signed bool) *built {
	r := &mem{blobs: map[string][]byte{}, tags: map[string]string{}, referrers: map[string]image.Index{}}
	cfg := r.put([]byte(`{"architecture":"amd64","os":"linux","config":{"User":"1000","Cmd":["/app"]},"rootfs":{"type":"layers"}}`))
	lb := gz(tarOf(map[string]string{"app": "binary", "etc/conf": "x=1"}))
	ld := r.put(lb)
	man := r.put(js(image.Manifest{SchemaVersion: 2, MediaType: image.OCIManifest,
		Config: image.Descriptor{MediaType: image.OCIConfig, Digest: cfg, Size: int64(len(r.blobs[cfg]))},
		Layers: []image.Descriptor{{MediaType: layer.GzipType, Digest: ld, Size: int64(len(lb))}}}))
	idx := r.put(js(image.Index{SchemaVersion: 2, MediaType: image.OCIIndex, Manifests: []image.Descriptor{
		{MediaType: image.OCIManifest, Digest: man, Size: int64(len(r.blobs[man])), Platform: &image.Platform{OS: "linux", Architecture: "amd64"}}}}))
	r.tags["1.0"] = idx
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	keys, _ := sign.Keys([]string{base64.StdEncoding.EncodeToString(der)})
	if signed {
		payload := []byte(`{"critical":{"identity":{"docker-reference":"registry.example.org/apps/web"},"image":{"docker-manifest-digest":"` + idx + `"},"type":"cosign container image signature"},"optional":null}`)
		pd := r.put(payload)
		h := sha256.Sum256(payload)
		sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
		cfg2 := r.put([]byte("{}"))
		sm := r.put(js(image.Manifest{SchemaVersion: 2, MediaType: image.OCIManifest,
			Config: image.Descriptor{MediaType: image.OCIConfig, Digest: cfg2, Size: 2},
			Layers: []image.Descriptor{{MediaType: sign.PayloadType, Digest: pd, Size: int64(len(payload)),
				Annotations: map[string]string{sign.SigAnnotation: base64.StdEncoding.EncodeToString(sig)}}}}))
		r.tags[sign.Tag(idx)] = sm
	}
	return &built{repo: r, index: idx, layerDg: ld, key: k, keys: keys}
}

var ref, _ = ct.ParseRef("registry.example.org/apps/web:1.0")

func root(t *testing.T) (*os.Root, string) {
	d := t.TempDir()
	os.Mkdir(filepath.Join(d, "root"), 0o755)
	os.Mkdir(filepath.Join(d, "staging"), 0o755)
	r, _ := os.OpenRoot(filepath.Join(d, "root"))
	t.Cleanup(func() { r.Close() })
	return r, d
}

var lopts = layer.Options{NoOwnership: runtime.GOOS != "linux" || os.Geteuid() != 0}

func pol(b *built) Policy {
	return Policy{Signature: "require", Keys: b.keys, MaxSize: 1 << 20, MaxUnpacked: 1 << 20}
}

// The control for T-CT-5: a signed image verifies and unpacks.
func TestSignedImagePulls(t *testing.T) {
	b := build(t, true)
	rec, m, err := Resolve(context.Background(), b.repo, ref, pol(b))
	if err != nil {
		t.Fatal(err)
	}
	if rec.Digest != b.index || rec.PlatformDigest == "" || rec.Signature != sign.Verified {
		t.Fatalf("%+v", rec)
	}
	r, d := root(t)
	rec, err = Unpack(context.Background(), b.repo, rec, m, r, pol(b), Options{Staging: filepath.Join(d, "staging"), Layer: lopts})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(d, "root", "app")); string(got) != "binary" {
		t.Error("the layer isn't unpacked")
	}
	if rec.Config.Run.User != "1000" || rec.Unpacked != 9 {
		t.Errorf("%+v", rec)
	}
	if ents, _ := os.ReadDir(filepath.Join(d, "staging")); len(ents) != 0 {
		t.Error("a layer was left in staging")
	}
}

func TestUnsignedIsRefusedBeforeAnyLayer(t *testing.T) {
	b := build(t, false)
	_, _, err := Resolve(context.Background(), b.repo, ref, pol(b))
	if err == nil || !strings.Contains(err.Error(), "E-CT-11") {
		t.Fatalf("got %v", err)
	}
	for _, f := range b.repo.fetched {
		if f == b.layerDg {
			t.Error("a layer was fetched before the signature was checked")
		}
	}
	// warn lets it through, saying so.
	p := pol(b)
	p.Signature = "warn"
	rec, _, err := Resolve(context.Background(), b.repo, ref, p)
	if err != nil || rec.Signature != sign.Unsigned {
		t.Errorf("warn: %v %s", err, rec.Signature)
	}
}

func TestWrongKeyIsRefused(t *testing.T) {
	b := build(t, true)
	other := build(t, false)
	p := pol(b)
	p.Keys = other.keys
	if _, _, err := Resolve(context.Background(), b.repo, ref, p); err == nil {
		t.Error("a signature by an untrusted key was taken")
	}
}

func TestOverSizeIsRefusedBeforeDownload(t *testing.T) {
	b := build(t, true)
	p := pol(b)
	p.MaxSize = 10
	if _, _, err := Resolve(context.Background(), b.repo, ref, p); err == nil || !strings.Contains(err.Error(), "max-image-size") {
		t.Errorf("got %v", err)
	}
	if len(b.repo.fetched) != 0 {
		t.Errorf("fetched %v", b.repo.fetched)
	}
}

// A tampered layer, whose bytes aren't its digest, is refused before it's unpacked.
func TestTamperedLayerIsRefused(t *testing.T) {
	b := build(t, true)
	rec, m, err := Resolve(context.Background(), b.repo, ref, pol(b))
	if err != nil {
		t.Fatal(err)
	}
	b.repo.blobs[b.layerDg] = gz(tarOf(map[string]string{"app": "evil!!"}))
	r, d := root(t)
	if _, err := Unpack(context.Background(), b.repo, rec, m, r, pol(b), Options{Staging: filepath.Join(d, "staging"), Layer: lopts}); err == nil {
		t.Fatal("a tampered layer was unpacked")
	}
	if _, err := os.Stat(filepath.Join(d, "root", "app")); err == nil {
		t.Error("something of the tampered layer was written")
	}
}

func TestLayoutCarriesItsSignature(t *testing.T) {
	b := build(t, true)
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	add := func(n string, c []byte) {
		w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(c))})
		w.Write(c)
	}
	add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	add("index.json", js(image.Index{SchemaVersion: 2, Manifests: []image.Descriptor{
		{MediaType: image.OCIIndex, Digest: b.index, Annotations: map[string]string{RefName: "1.0"}},
		{MediaType: image.OCIManifest, Digest: b.repo.tags[sign.Tag(b.index)], Annotations: map[string]string{RefName: sign.Tag(b.index)}},
	}}))
	for d, c := range b.repo.blobs {
		add("blobs/sha256/"+strings.TrimPrefix(d, "sha256:"), c)
	}
	w.Close()
	l, err := image.OpenLayout(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	rec, m, err := Resolve(context.Background(), LayoutSource{l}, ref, pol(b))
	if err != nil || rec.Signature != sign.Verified {
		t.Fatalf("%v %s", err, rec.Signature)
	}
	r, d := root(t)
	if _, err := Unpack(context.Background(), LayoutSource{l}, rec, m, r, pol(b), Options{Staging: filepath.Join(d, "staging"), Layer: lopts}); err != nil {
		t.Fatal(err)
	}
}

// cosign save writes a layout that names nothing by tag: one image and its signature manifest,
// each by a kind annotation. It loads (met on the lab: "v1: not found"). The control: with two
// images there's no telling which the tag is, and nothing is found.
func TestCosignSavedLayout(t *testing.T) {
	b := build(t, true)
	mk := func(extra ...image.Descriptor) *image.Layout {
		var buf bytes.Buffer
		w := tar.NewWriter(&buf)
		add := func(n string, c []byte) {
			w.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(c))})
			w.Write(c)
		}
		ms := append([]image.Descriptor{
			{MediaType: image.OCIIndex, Digest: b.index, Annotations: map[string]string{"kind": "dev.cosignproject.cosign/image"}},
			{MediaType: image.OCIManifest, Digest: b.repo.tags[sign.Tag(b.index)], Annotations: map[string]string{"kind": "dev.cosignproject.cosign/sigs"}},
		}, extra...)
		add("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
		add("index.json", js(image.Index{SchemaVersion: 2, Manifests: ms}))
		for d, c := range b.repo.blobs {
			add("blobs/sha256/"+strings.TrimPrefix(d, "sha256:"), c)
		}
		w.Close()
		l, err := image.OpenLayout(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	rec, _, err := Resolve(context.Background(), LayoutSource{mk()}, ref, pol(b))
	if err != nil || rec.Signature != sign.Verified {
		t.Fatalf("a cosign save layout: %v %s", err, rec.Signature)
	}
	two := mk(image.Descriptor{MediaType: image.OCIManifest, Digest: b.repo.tags[sign.Tag(b.index)], Annotations: map[string]string{"kind": "dev.cosignproject.cosign/image"}})
	if _, _, err := Resolve(context.Background(), LayoutSource{two}, ref, pol(b)); err == nil {
		t.Error("control: a tag was found among two images")
	}
}

// bundleReferrer signs subject's digest as cosign 3 does by default (M13-7), a bundle in an OCI 1.1
// artifact whose subject is about, and lists it under the referrers tag of tagFor, as a registry
// without the referrers API keeps it, with the empty type the lab's registry gave it.
func bundleReferrer(b *built, k *ecdsa.PrivateKey, digest, about, tagFor string) {
	r := b.repo
	st := js(map[string]any{"_type": "https://in-toto.io/Statement/v1", "predicateType": "https://sigstore.dev/cosign/sign/v1", "predicate": map[string]any{},
		"subject": []any{map[string]any{"digest": map[string]string{"sha256": strings.TrimPrefix(digest, "sha256:")}}}})
	pae := []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len("application/vnd.in-toto+json"), "application/vnd.in-toto+json", len(st), st))
	h := sha256.Sum256(pae)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	bundle := js(map[string]any{"mediaType": sign.BundleType, "verificationMaterial": map[string]any{"publicKey": map[string]any{"hint": "x"}},
		"dsseEnvelope": map[string]any{"payload": base64.StdEncoding.EncodeToString(st), "payloadType": "application/vnd.in-toto+json",
			"signatures": []any{map[string]any{"sig": base64.StdEncoding.EncodeToString(sig)}}}})
	bd := r.put(bundle)
	empty := r.put([]byte("{}"))
	sm := r.put(js(image.Manifest{SchemaVersion: 2, MediaType: image.OCIManifest, ArtifactType: sign.BundleType,
		Config:  image.Descriptor{MediaType: "application/vnd.oci.empty.v1+json", Digest: empty, Size: 2},
		Layers:  []image.Descriptor{{MediaType: sign.BundleType, Digest: bd, Size: int64(len(bundle))}},
		Subject: &image.Descriptor{MediaType: image.OCIIndex, Digest: about, Size: 1}}))
	ix := r.put(js(image.Index{SchemaVersion: 2, MediaType: image.OCIIndex, Manifests: []image.Descriptor{
		{MediaType: image.OCIManifest, ArtifactType: "application/vnd.oci.empty.v1+json", Digest: sm, Size: int64(len(r.blobs[sm]))}}}))
	r.tags[sign.ReferrersTag(tagFor)] = ix
}

// M13-7: an image signed in cosign 3's default bundle form, kept under the referrers tag, verifies,
// which is the control; a wrong key, another digest, and a referrer of another image under this image's
// referrers tag are each refused.
func TestBundleSignedImagePulls(t *testing.T) {
	b := build(t, false)
	bundleReferrer(b, b.key, b.index, b.index, b.index)
	rec, _, err := Resolve(context.Background(), b.repo, ref, pol(b))
	if err != nil || rec.Signature != sign.Verified {
		t.Fatalf("the control: %v %+v", err, rec)
	}

	b = build(t, false)
	other := build(t, false)
	bundleReferrer(b, other.key, b.index, b.index, b.index)
	if _, _, err := Resolve(context.Background(), b.repo, ref, pol(b)); err == nil || !strings.Contains(err.Error(), "E-CT-11") {
		t.Errorf("wrong key: %v", err)
	}

	b = build(t, false)
	bundleReferrer(b, b.key, "sha256:"+strings.Repeat("cc", 32), b.index, b.index)
	if _, _, err := Resolve(context.Background(), b.repo, ref, pol(b)); err == nil || !strings.Contains(err.Error(), "E-CT-11") {
		t.Errorf("another digest: %v", err)
	}

	// A good bundle for another image, listed under this one's referrers tag: its subject isn't this image.
	b = build(t, false)
	bundleReferrer(b, b.key, b.index, "sha256:"+strings.Repeat("dd", 32), b.index)
	if rec, _, err := Resolve(context.Background(), b.repo, ref, pol(b)); err == nil || rec.Signature != sign.Unsigned {
		t.Errorf("another image's referrer: %v %s", err, rec.Signature)
	}
}

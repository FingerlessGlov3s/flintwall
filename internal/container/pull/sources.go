package pull

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"flintwall.org/flintwall/internal/container/image"
	"flintwall.org/flintwall/internal/container/registry"
	"flintwall.org/flintwall/internal/container/sign"
)

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }

// Repo is a registry's repository as a source.
type Repo struct {
	Client *registry.Client
	Name   string
}

// Manifest fetches by tag or digest.
func (r Repo) Manifest(ctx context.Context, ref string) ([]byte, string, string, error) {
	return r.Client.Manifest(ctx, r.Name, ref)
}

// Blob fetches a blob.
func (r Repo) Blob(ctx context.Context, digest string, w io.Writer, max int64) (int64, error) {
	return r.Client.Blob(ctx, r.Name, digest, w, max)
}

// Referrers lists referrers.
func (r Repo) Referrers(ctx context.Context, digest string) (image.Index, error) {
	return r.Client.Referrers(ctx, r.Name, digest)
}

// RefName is the annotation a layout's index.json names a manifest by, a tag.
const RefName = "org.opencontainers.image.ref.name"

// LayoutSource is an uploaded OCI layout as a source. A tag is found by its index.json annotation,
// the signature tag included, so a layout carries its signature as a registry does.
type LayoutSource struct{ L *image.Layout }

// Manifest finds by digest or by the ref.name annotation.
func (s LayoutSource) Manifest(_ context.Context, ref string) ([]byte, string, string, error) {
	dg := ref
	if !strings.HasPrefix(ref, "sha256:") {
		dg = ""
		for _, d := range s.L.Index.Manifests {
			if d.Annotations[RefName] == ref {
				dg = d.Digest
			}
		}
		if dg == "" && ref == "latest" && len(s.L.Index.Manifests) == 1 {
			dg = s.L.Index.Manifests[0].Digest
		}
		if dg == "" {
			dg = s.cosignSaved(ref)
		}
		if dg == "" {
			return nil, "", "", fmt.Errorf("%s: %w", ref, registry.ErrNotFound)
		}
	}
	if !s.L.Has(dg) {
		return nil, "", "", fmt.Errorf("%s: %w", dg, registry.ErrNotFound)
	}
	b, err := s.L.Blob(dg, image.MaxManifest)
	if err != nil {
		return nil, "", "", err
	}
	mt, err := image.Kind(b, "")
	return b, mt, dg, err
}

// The kind annotations of a layout cosign save writes, which names nothing by tag: one image, and
// the signature manifest for it.
const (
	cosignKind       = "kind"
	cosignKindImage  = "dev.cosignproject.cosign/image"
	cosignKindImages = "dev.cosignproject.cosign/sigs"
)

// cosignSaved finds a tag in a layout from cosign save, which holds one image and its signatures
// by kind, not by ref.name (met on the lab: load said "v1: not found"). Only when there's exactly
// one image: the tag is that image, and its signature tag (sha256-<hex>.sig) is the one signature
// manifest, for that image's digest only. Anything less certain is not found.
func (s LayoutSource) cosignSaved(ref string) string {
	var img, sigs []string
	for _, d := range s.L.Index.Manifests {
		switch d.Annotations[cosignKind] {
		case cosignKindImage:
			img = append(img, d.Digest)
		case cosignKindImages:
			sigs = append(sigs, d.Digest)
		}
	}
	if len(img) != 1 {
		return ""
	}
	if strings.HasPrefix(ref, "sha256-") && !strings.HasSuffix(ref, ".sig") {
		// The referrers tag (M13-7) is never the image.
		return ""
	}
	if strings.HasSuffix(ref, ".sig") {
		if len(sigs) == 1 && ref == sign.Tag(img[0]) {
			return sigs[0]
		}
		return ""
	}
	return img[0]
}

// Blob copies a blob out of the layout.
func (s LayoutSource) Blob(_ context.Context, digest string, w io.Writer, max int64) (int64, error) {
	r, size, err := s.L.Reader(digest)
	if err != nil {
		return 0, err
	}
	if size > max {
		return 0, fmt.Errorf("blob %s is over the limit", digest)
	}
	return io.Copy(w, r)
}

// Referrers finds manifests in the layout whose subject is digest.
func (s LayoutSource) Referrers(_ context.Context, digest string) (image.Index, error) {
	var ix image.Index
	for _, d := range s.L.Index.Manifests {
		if !s.L.Has(d.Digest) || d.ArtifactType == "" {
			continue
		}
		b, err := s.L.Blob(d.Digest, image.MaxManifest)
		if err != nil {
			continue
		}
		var m image.Manifest
		if json.Unmarshal(b, &m) == nil && m.Subject != nil && m.Subject.Digest == digest {
			ix.Manifests = append(ix.Manifests, d)
		}
	}
	return ix, nil
}

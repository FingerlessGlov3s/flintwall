// Package pull fetches an image from a registry or an uploaded OCI layout, verifies it and unpacks
// it, in the order that keeps untrusted bytes away from every parser for as long as possible: the
// manifest by its digest, the size against max-image-size, the signature against the trusted keys,
// then each layer whole against its digest before any of it is decompressed or unpacked.
package pull

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"flintwall.org/flintwall/internal/container/image"
	"flintwall.org/flintwall/internal/container/layer"
	"flintwall.org/flintwall/internal/container/registry"
	"flintwall.org/flintwall/internal/container/sign"
	ct "flintwall.org/flintwall/internal/schema/container"
)

// Source is where an image comes from: a registry's repository, or a layout.
type Source interface {
	Manifest(ctx context.Context, ref string) (body []byte, mediaType, digest string, err error)
	Blob(ctx context.Context, digest string, w io.Writer, max int64) (int64, error)
	Referrers(ctx context.Context, digest string) (image.Index, error)
}

// Policy is a registry's verification and limits.
type Policy struct {
	Signature   string // require, warn or none
	Keys        []sign.Key
	MaxSize     int64 // max-image-size
	MaxUnpacked int64 // max-unpacked-size
}

// Record is what a pull found, kept on the state dataset and shown in /container/image's status.
type Record struct {
	Reference      string         `json:"reference"`
	Digest         string         `json:"digest"`
	PlatformDigest string         `json:"platform-digest,omitempty"`
	Size           int64          `json:"size"`
	Unpacked       int64          `json:"unpacked-size"`
	Signature      sign.State     `json:"signature-state"`
	SignedBy       string         `json:"signed-by,omitempty"`
	SignatureWhy   string         `json:"signature-why,omitempty"`
	Config         image.Config   `json:"config"`
	Dropped        map[string]int `json:"xattrs-dropped,omitempty"`
	PulledAt       time.Time      `json:"pulled-at"`
}

// Options are the unpack's.
type Options struct {
	Staging string // a directory for a layer while it's checked: on the image's own dataset
	Layer   layer.Options
	Now     func() time.Time
}

// Resolve reads what a reference names, and its signature, with nothing downloaded beyond manifests
// and signature payloads. A refused signature or size stops it here.
func Resolve(ctx context.Context, src Source, ref ct.Ref, pol Policy) (Record, image.Manifest, error) {
	want := ref.Digest
	if want == "" {
		want = ref.Tag
		if want == "" {
			want = "latest"
		}
	}
	body, mt, dg, err := src.Manifest(ctx, want)
	if err != nil {
		return Record{}, image.Manifest{}, fmt.Errorf("manifest: %w", err)
	}
	rec := Record{Reference: ref.String(), Digest: dg}
	digests := []string{dg}
	if image.IsIndex(mt) {
		ix, err := image.ParseIndex(body)
		if err != nil {
			return rec, image.Manifest{}, err
		}
		d, err := image.Pick(ix)
		if err != nil {
			return rec, image.Manifest{}, err
		}
		if body, _, rec.PlatformDigest, err = src.Manifest(ctx, d.Digest); err != nil {
			return rec, image.Manifest{}, fmt.Errorf("platform manifest: %w", err)
		}
		if rec.PlatformDigest != d.Digest {
			return rec, image.Manifest{}, errors.New("the platform manifest isn't the digest its index names")
		}
		digests = append(digests, rec.PlatformDigest)
	}
	m, err := image.ParseManifest(body)
	if err != nil {
		return rec, m, err
	}
	rec.Size = m.Size()
	if pol.MaxSize > 0 && rec.Size > pol.MaxSize {
		return rec, m, fmt.Errorf("the image is %d bytes to download, over max-image-size", rec.Size)
	}
	var cands []sign.Candidate
	if pol.Signature != "none" {
		cands, err = signatures(ctx, src, digests)
		if err != nil {
			return rec, m, fmt.Errorf("signatures: %w", err)
		}
	}
	res := sign.Verify(cands, pol.Keys, sign.Subject{Repository: ref.Host + "/" + ref.Repository, Digests: digests})
	res, err = sign.Decide(pol.Signature, res)
	rec.Signature, rec.SignedBy, rec.SignatureWhy = res.State, res.SignedBy, res.Why
	return rec, m, err
}

// signatures finds candidates by the signature tag and by referrers, for each digest.
func signatures(ctx context.Context, src Source, digests []string) ([]sign.Candidate, error) {
	var out []sign.Candidate
	fetch := func(d image.Descriptor) ([]byte, error) {
		var b bytes.Buffer
		if _, err := src.Blob(ctx, d.Digest, &b, sign.MaxPayload); err != nil {
			return nil, err
		}
		return b.Bytes(), nil
	}
	add := func(body []byte) error {
		m, err := parseSigManifest(body)
		if err != nil {
			return err
		}
		c, err := sign.FromManifest(m, fetch)
		out = append(out, c...)
		return err
	}
	for _, d := range digests {
		body, _, _, err := src.Manifest(ctx, sign.Tag(d))
		switch {
		case errors.Is(err, registry.ErrNotFound):
		case err != nil:
			return nil, err
		default:
			if err := add(body); err != nil {
				return nil, err
			}
		}
		ix, err := src.Referrers(ctx, d)
		if err != nil {
			return nil, err
		}
		refs := sign.Referrers(ix)
		// A registry without the referrers API keeps them under the referrers tag, where cosign 3 puts
		// its bundles (M13-7).
		tbody, mt, _, err := src.Manifest(ctx, sign.ReferrersTag(d))
		switch {
		case errors.Is(err, registry.ErrNotFound):
		case err != nil:
			return nil, err
		case image.IsIndex(mt):
			tix, err := image.ParseIndex(tbody)
			if err != nil {
				return nil, fmt.Errorf("the referrers tag: %w", err)
			}
			refs = append(refs, sign.Referrers(tix)...)
		}
		seen := map[string]bool{}
		for _, r := range refs {
			if seen[r.Digest] {
				continue
			}
			seen[r.Digest] = true
			if len(seen) > sign.MaxReferrers {
				return nil, fmt.Errorf("more than %d signature manifests for %s", sign.MaxReferrers, d)
			}
			body, _, _, err := src.Manifest(ctx, r.Digest)
			if err != nil {
				return nil, err
			}
			m, err := parseSigManifest(body)
			if err != nil {
				return nil, err
			}
			// Only an artifact of this image: a referrers tag is just a tag, which anyone who may push
			// can point at anything.
			if m.Subject == nil || m.Subject.Digest != d {
				continue
			}
			if err := add(body); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// parseSigManifest reads a signature manifest, whose layers aren't image layers.
func parseSigManifest(b []byte) (image.Manifest, error) {
	if _, err := image.Kind(b, ""); err != nil {
		return image.Manifest{}, err
	}
	var m image.Manifest
	if err := jsonUnmarshal(b, &m); err != nil {
		return m, err
	}
	return m, nil
}

// Unpack fetches the config and layers of a resolved image onto root.
func Unpack(ctx context.Context, src Source, rec Record, m image.Manifest, root *os.Root, pol Policy, opt Options) (Record, error) {
	var cb bytes.Buffer
	if m.Config.Size > image.MaxConfig {
		return rec, errors.New("an image config over 8 MiB")
	}
	if _, err := src.Blob(ctx, m.Config.Digest, &cb, image.MaxConfig); err != nil {
		return rec, fmt.Errorf("config: %w", err)
	}
	if err := image.Check(cb.Bytes(), m.Config.Digest); err != nil {
		return rec, fmt.Errorf("config: %w", err)
	}
	cfg, err := image.ParseConfig(cb.Bytes())
	if err != nil {
		return rec, err
	}
	rec.Config = cfg
	st := &layer.Stats{}
	for _, l := range m.Layers {
		if err := oneLayer(ctx, src, l, root, pol, st, opt); err != nil {
			return rec, fmt.Errorf("layer %s: %w", l.Digest, err)
		}
	}
	rec.Unpacked, rec.Dropped = st.Bytes, st.Dropped
	if opt.Now != nil {
		rec.PulledAt = opt.Now()
	}
	return rec, nil
}

func oneLayer(ctx context.Context, src Source, l image.Descriptor, root *os.Root, pol Policy, st *layer.Stats, opt Options) error {
	f, err := os.CreateTemp(opt.Staging, "layer-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err := src.Blob(ctx, l.Digest, f, l.Size); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if err := image.CheckReader(f, l.Digest, l.Size); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	rc, err := layer.Decompress(l.MediaType, f)
	if err != nil {
		return err
	}
	defer rc.Close()
	return layer.Apply(ctx, root, rc, layer.Limits{MaxBytes: pol.MaxUnpacked, MaxID: 65535}, st, opt.Layer)
}

// Package image reads OCI and Docker v2 schema 2 manifests, indexes and image configs, and OCI
// layouts for load. Every blob is checked against its digest before it's parsed, so nothing here
// reads bytes that weren't the ones named.
package image

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"

	"flintwall.org/flintwall/internal/container/layer"
	"flintwall.org/flintwall/internal/container/oci"
)

// Media types.
const (
	OCIManifest    = "application/vnd.oci.image.manifest.v1+json"
	OCIIndex       = "application/vnd.oci.image.index.v1+json"
	OCIConfig      = "application/vnd.oci.image.config.v1+json"
	DockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	DockerList     = "application/vnd.docker.distribution.manifest.list.v2+json"
	DockerConfig   = "application/vnd.docker.container.image.v1+json"
)

// ManifestTypes is what's asked for, in the Accept header, and accepted.
var ManifestTypes = []string{OCIIndex, OCIManifest, DockerList, DockerManifest}

// LayerTypes are the layer media types unpacked.
var LayerTypes = []string{layer.TarType, layer.GzipType, layer.ZstdType, layer.DockerGzip}

// MaxManifest bounds a manifest or index, which is read whole.
const MaxManifest = 4 << 20

// MaxConfig bounds an image config.
const MaxConfig = 8 << 20

// Descriptor names a blob.
type Descriptor struct {
	MediaType    string            `json:"mediaType"`
	Digest       string            `json:"digest"`
	Size         int64             `json:"size"`
	URLs         []string          `json:"urls,omitempty"`
	Platform     *Platform         `json:"platform,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
	ArtifactType string            `json:"artifactType,omitempty"`
}

// Platform is a manifest's in an index.
type Platform struct {
	Architecture string `json:"architecture"`
	OS           string `json:"os"`
	Variant      string `json:"variant,omitempty"`
}

// Manifest is one image's.
type Manifest struct {
	SchemaVersion int               `json:"schemaVersion"`
	MediaType     string            `json:"mediaType,omitempty"`
	ArtifactType  string            `json:"artifactType,omitempty"`
	Config        Descriptor        `json:"config"`
	Layers        []Descriptor      `json:"layers"`
	Subject       *Descriptor       `json:"subject,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

// Index lists manifests.
type Index struct {
	SchemaVersion int          `json:"schemaVersion"`
	MediaType     string       `json:"mediaType,omitempty"`
	Manifests     []Descriptor `json:"manifests"`
}

// Digest is a blob's sha256 digest.
func Digest(b []byte) string {
	h := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(h[:])
}

// Check says whether b is the blob digest names.
func Check(b []byte, digest string) error {
	if !strings.HasPrefix(digest, "sha256:") {
		return fmt.Errorf("digest %q isn't sha256", digest)
	}
	if got := Digest(b); got != digest {
		return fmt.Errorf("content is %s, not %s", got, digest)
	}
	return nil
}

// Kind reads which a manifest or index is, from its mediaType field, or from the Content-Type it
// came with when it has none. A body whose type and field disagree is refused.
func Kind(b []byte, contentType string) (string, error) {
	var probe struct {
		SchemaVersion int             `json:"schemaVersion"`
		MediaType     string          `json:"mediaType"`
		Manifests     json.RawMessage `json:"manifests"`
		Layers        json.RawMessage `json:"layers"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return "", fmt.Errorf("not a manifest: %w", err)
	}
	if probe.SchemaVersion != 2 {
		return "", fmt.Errorf("schema version %d: only 2 is read", probe.SchemaVersion)
	}
	mt := probe.MediaType
	ct, _, _ := strings.Cut(contentType, ";")
	ct = strings.TrimSpace(ct)
	if mt == "" {
		mt = ct
	}
	if mt == "" {
		switch {
		case probe.Manifests != nil && probe.Layers == nil:
			mt = OCIIndex
		case probe.Layers != nil && probe.Manifests == nil:
			mt = OCIManifest
		}
	}
	if ct != "" && probe.MediaType != "" && ct != probe.MediaType && slices.Contains(ManifestTypes, ct) {
		return "", fmt.Errorf("served as %s and says it's %s", ct, probe.MediaType)
	}
	if !slices.Contains(ManifestTypes, mt) {
		return "", fmt.Errorf("media type %q isn't a manifest or index Flintwall reads", mt)
	}
	isIndex := mt == OCIIndex || mt == DockerList
	if (isIndex && probe.Layers != nil) || (!isIndex && probe.Manifests != nil) {
		return "", errors.New("both a manifest and an index")
	}
	return mt, nil
}

// IsIndex says whether a media type is an index.
func IsIndex(mt string) bool { return mt == OCIIndex || mt == DockerList }

// ParseIndex reads an index.
func ParseIndex(b []byte) (Index, error) {
	var ix Index
	if err := json.Unmarshal(b, &ix); err != nil {
		return ix, err
	}
	return ix, nil
}

// ParseManifest reads a manifest and checks what it names: a config, layers of a type unpacked,
// and no layer that would be fetched from anywhere but the registry.
func ParseManifest(b []byte) (Manifest, error) {
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return m, err
	}
	if m.Config.MediaType != OCIConfig && m.Config.MediaType != DockerConfig {
		return m, fmt.Errorf("config media type %q isn't an image config", m.Config.MediaType)
	}
	if len(m.Layers) == 0 {
		return m, errors.New("an image with no layers")
	}
	// A config's size is checked as a layer's is, and the total summed without wrapping: a negative
	// size, or two near 2^62, made the total small and max-image-size passed (A-813).
	if m.Config.Size <= 0 || m.Config.Size > MaxConfig {
		return m, fmt.Errorf("the config's size %d isn't between 1 byte and 8 MiB", m.Config.Size)
	}
	total := m.Config.Size
	for _, l := range m.Layers {
		if l.Size < 0 || l.Size > math.MaxInt64-total {
			return m, fmt.Errorf("layer %s's size %d is negative or takes the image past 2^63 bytes", l.Digest, l.Size)
		}
		total += l.Size
		if len(l.URLs) > 0 {
			return m, fmt.Errorf("layer %s is to be fetched from elsewhere: only listed registries are", l.Digest)
		}
		if !slices.Contains(LayerTypes, l.MediaType) {
			return m, fmt.Errorf("layer %s's media type %q isn't unpacked", l.Digest, l.MediaType)
		}
		if !strings.HasPrefix(l.Digest, "sha256:") {
			return m, fmt.Errorf("layer %s is malformed", l.Digest)
		}
	}
	return m, nil
}

// Size is a manifest's download: its config and layers. A negative size or a sum past 2^63-1, which
// ParseManifest refuses, gives math.MaxInt64, so a limit compared with it fails closed.
func (m Manifest) Size() int64 {
	if m.Config.Size < 0 {
		return math.MaxInt64
	}
	n := m.Config.Size
	for _, l := range m.Layers {
		if l.Size < 0 || l.Size > math.MaxInt64-n {
			return math.MaxInt64
		}
		n += l.Size
	}
	return n
}

// Arch and OS of the one platform the box runs.
const (
	Arch = "amd64"
	OS   = "linux"
)

// Pick returns the linux/amd64 manifest in an index (E-CT-12 when there's none).
func Pick(ix Index) (Descriptor, error) {
	for _, d := range ix.Manifests {
		if d.Platform != nil && d.Platform.OS == OS && d.Platform.Architecture == Arch &&
			(d.MediaType == OCIManifest || d.MediaType == DockerManifest) {
			return d, nil
		}
	}
	return Descriptor{}, errors.New("E-CT-12: the index has no linux/amd64 manifest")
}

// Config is an image's config as far as Flintwall reads it.
type Config struct {
	Architecture string
	OS           string
	Run          oci.ImageConfig
	DiffIDs      []string
}

// ParseConfig reads an image config.
func ParseConfig(b []byte) (Config, error) {
	var raw struct {
		Architecture string `json:"architecture"`
		OS           string `json:"os"`
		Config       struct {
			User         string              `json:"User"`
			Env          []string            `json:"Env"`
			Entrypoint   []string            `json:"Entrypoint"`
			Cmd          []string            `json:"Cmd"`
			WorkingDir   string              `json:"WorkingDir"`
			ExposedPorts map[string]struct{} `json:"ExposedPorts"`
			StopSignal   string              `json:"StopSignal"`
		} `json:"config"`
		RootFS struct {
			Type    string   `json:"type"`
			DiffIDs []string `json:"diff_ids"`
		} `json:"rootfs"`
	}
	if err := json.Unmarshal(b, &raw); err != nil {
		return Config{}, err
	}
	if raw.OS != OS || raw.Architecture != Arch {
		return Config{}, fmt.Errorf("the image is %s/%s, and the box runs %s/%s", raw.OS, raw.Architecture, OS, Arch)
	}
	c := Config{Architecture: raw.Architecture, OS: raw.OS, DiffIDs: raw.RootFS.DiffIDs, Run: oci.ImageConfig{
		User: raw.Config.User, Env: raw.Config.Env, Entrypoint: raw.Config.Entrypoint, Cmd: raw.Config.Cmd,
		WorkingDir: raw.Config.WorkingDir, StopSignal: raw.Config.StopSignal,
	}}
	for p := range raw.Config.ExposedPorts {
		c.Run.ExposedPorts = append(c.Run.ExposedPorts, p)
	}
	slices.Sort(c.Run.ExposedPorts)
	return c, nil
}

// CheckReader reads a stream to its end and says whether it's the blob digest names, reading at
// most size bytes. A layer is checked this way, whole, before any of it is parsed: from a temporary
// file after download, or from its place in an uploaded layout.
func CheckReader(r io.Reader, digest string, size int64) error {
	if !strings.HasPrefix(digest, "sha256:") {
		return fmt.Errorf("digest %q isn't sha256", digest)
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(r, size+1))
	if err != nil {
		return err
	}
	if n != size {
		return fmt.Errorf("blob %s is %d bytes, not the %d its descriptor says", digest, n, size)
	}
	if got := "sha256:" + hex.EncodeToString(h.Sum(nil)); got != digest {
		return fmt.Errorf("content is %s, not %s", got, digest)
	}
	return nil
}

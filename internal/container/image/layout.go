package image

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Layout is an OCI image layout in a tar, as load takes it: oci-layout, index.json and
// blobs/sha256/<hex>. It's read in place: members are found by one pass over the headers, and a
// blob is read from its offset only when asked for, then checked against its digest.
type Layout struct {
	ra    io.ReaderAt
	blobs map[string]member
	Index Index
}

type member struct{ off, size int64 }

var blobRE = regexp.MustCompile(`^blobs/sha256/[0-9a-f]{64}$`)

// counter knows where in the tar it is, so a member's data offset is known after its header.
type counter struct {
	r   io.Reader
	off int64
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.off += int64(n)
	return n, err
}

// MaxLayoutMembers bounds the members a layout may have.
const MaxLayoutMembers = 4096

// OpenLayout reads a layout's members. Anything else in the tar is refused, so nothing unlisted
// rides along.
func OpenLayout(ra io.ReaderAt, size int64) (*Layout, error) {
	c := &counter{r: io.NewSectionReader(ra, 0, size)}
	tr := tar.NewReader(c)
	l := &Layout{ra: ra, blobs: map[string]member{}}
	var layoutFile, indexFile []byte
	for n := 0; ; n++ {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("not a valid tar: %w", err)
		}
		if n > MaxLayoutMembers {
			return nil, errors.New("too many members for an image layout")
		}
		name := strings.TrimPrefix(h.Name, "./")
		switch {
		// The layout's own directories, the top one included: tar -C dir -cf x.tar . writes "./"
		// first, which the lab's first load met.
		case h.Typeflag == tar.TypeDir && (name == "" || name == "blobs/" || name == "blobs/sha256/"):
		case h.Typeflag != tar.TypeReg:
			return nil, fmt.Errorf("member %q isn't a regular file", h.Name)
		case name == "oci-layout" || name == "index.json":
			if h.Size > MaxManifest {
				return nil, fmt.Errorf("%s is too big", name)
			}
			b, err := io.ReadAll(io.LimitReader(tr, h.Size))
			if err != nil {
				return nil, err
			}
			if name == "oci-layout" {
				layoutFile = b
			} else {
				indexFile = b
			}
		case blobRE.MatchString(name):
			l.blobs["sha256:"+strings.TrimPrefix(name, "blobs/sha256/")] = member{off: c.off, size: h.Size}
		default:
			return nil, fmt.Errorf("member %q isn't part of an OCI image layout", h.Name)
		}
	}
	var lf struct {
		Version string `json:"imageLayoutVersion"`
	}
	if err := json.Unmarshal(layoutFile, &lf); err != nil || lf.Version != "1.0.0" {
		return nil, errors.New("no oci-layout with imageLayoutVersion 1.0.0")
	}
	if err := json.Unmarshal(indexFile, &l.Index); err != nil || l.Index.SchemaVersion != 2 {
		return nil, errors.New("no index.json with schemaVersion 2")
	}
	return l, nil
}

// Has says whether a blob is in the layout.
func (l *Layout) Has(digest string) bool { _, ok := l.blobs[digest]; return ok }

// Reader gives a blob's bytes as a stream, for a layer, which the caller checks as it reads.
func (l *Layout) Reader(digest string) (io.Reader, int64, error) {
	m, ok := l.blobs[digest]
	if !ok {
		return nil, 0, fmt.Errorf("blob %s isn't in the layout", digest)
	}
	return io.NewSectionReader(l.ra, m.off, m.size), m.size, nil
}

// Blob reads a small blob whole, checked against its digest.
func (l *Layout) Blob(digest string, max int64) ([]byte, error) {
	r, size, err := l.Reader(digest)
	if err != nil {
		return nil, err
	}
	if size > max {
		return nil, fmt.Errorf("blob %s is %d bytes, more than %d", digest, size, max)
	}
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return b, Check(b, digest)
}

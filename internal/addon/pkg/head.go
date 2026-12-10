package pkg

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
)

// HeadMax is the most of a package's start CheckHead needs: the index's header and body (64 KiB at
// most), and the signature's header and body (4 KiB at most), each a whole number of tar blocks.
const HeadMax = 512 + maxIndex + 512 + maxSig + 512

const block = 512

func blocks(n int64) int64 { return (n + block - 1) / block * block }

// tarHeader parses the one tar header at b[off:off+512].
func tarHeader(b []byte, off int64) (*tar.Header, error) {
	h, err := tar.NewReader(bytes.NewReader(b[off : off+block])).Next()
	if err != nil {
		return nil, fmt.Errorf("not a tar header at byte %d", off)
	}
	return h, nil
}

// CheckHead checks the start of a package as it is uploaded (A-1881), from as much of it as is held:
// the first member is INDEX, the index's first line is the package format's, and once the index and
// what follows it are whole, the signature passes as Read checks it (a trusted key that may sign for
// the publisher, the signed comment bound to the index), or the package is unsigned and the box
// allows that. done is false while more bytes are needed to decide; final says there are no more, so
// a package that ends inside its head is refused.
func CheckHead(b []byte, o Options) (done bool, err error) {
	short := func() (bool, error) {
		if o.final {
			return false, errors.New("the file ends inside the package's index or signature")
		}
		return false, nil
	}
	if len(b) < block {
		return short()
	}
	h, err := tarHeader(b, 0)
	if err != nil {
		return false, errors.New("not an addon package: it doesn't start with a tar header")
	}
	if h.Name != indexName || h.Typeflag != tar.TypeReg {
		return false, fmt.Errorf("not an addon package: its first member is %q, not %s", h.Name, indexName)
	}
	if h.Size < int64(len(indexMagic)) || h.Size > maxIndex {
		return false, fmt.Errorf("not an addon package: its index is %d bytes", h.Size)
	}
	body := b[block:]
	n := min(int64(len(body)), int64(len(indexMagic)))
	if !bytes.Equal(body[:n], []byte(indexMagic)[:n]) {
		return false, errors.New("not an addon package, or another format version: its index doesn't start with the format's line")
	}
	ixEnd := block + blocks(h.Size)
	if int64(len(b)) < ixEnd+block {
		return short()
	}
	ix := b[block : block+h.Size]
	h2, err := tarHeader(b, ixEnd)
	if err != nil {
		return false, fmt.Errorf("package: after the index: %w", err)
	}
	p := &Package{IndexBytes: ix}
	if h2.Name == sigName {
		if h2.Typeflag != tar.TypeReg || h2.Size > maxSig {
			return false, fmt.Errorf("package: %s is not a file of at most %d bytes", sigName, maxSig)
		}
		if int64(len(b)) < ixEnd+block+h2.Size {
			return short()
		}
		p.Sig = string(b[ixEnd+block : ixEnd+block+h2.Size])
	}
	if err := p.checkSignature(o); err != nil {
		return false, err
	}
	if p.Index, err = ParseIndex(ix); err != nil {
		return false, err
	}
	if !p.Signer.Unsigned {
		if err := p.checkComment(); err != nil {
			return false, err
		}
		if err := p.allowed(o.Trust); err != nil {
			return false, err
		}
	}
	if p.Index.Arch != Arch {
		return false, fmt.Errorf("package is for %s, and this box is %s", p.Index.Arch, Arch)
	}
	return true, nil
}

// Final is o for the last call of CheckHead, when the file is all there is.
func (o Options) Final() Options {
	o.final = true
	return o
}

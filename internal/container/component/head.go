package component

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
)

// HeadMax is how much of a bundle CheckHead reads: its first tar header and the start of its index.
const HeadMax = 512 + len(indexMagic)

// CheckHead checks the start of a bundle as it is uploaded (A-1881): a tar whose first member is
// INDEX, whose first line is the bundle format's. The signature and every file are install's to
// check. done is false while more bytes are needed; final says there are no more.
func CheckHead(b []byte, final bool) (done bool, err error) {
	if len(b) < 512 {
		if final {
			return false, errors.New("too short to be a component bundle")
		}
		return false, nil
	}
	h, err := tar.NewReader(bytes.NewReader(b[:512])).Next()
	if err != nil {
		return false, errors.New("not a component bundle: it doesn't start with a tar header")
	}
	if h.Name != indexName || h.Typeflag != tar.TypeReg || h.Size > maxIndex {
		return false, fmt.Errorf("not a component bundle: its first member is %q, not %s", h.Name, indexName)
	}
	body := b[512:]
	n := min(len(body), len(indexMagic))
	if !bytes.Equal(body[:n], []byte(indexMagic)[:n]) {
		return false, errors.New("not a component bundle, or another format version: its index doesn't start with the format's line")
	}
	if n < len(indexMagic) {
		if final {
			return false, errors.New("the file ends inside the bundle's index")
		}
		return false, nil
	}
	return true, nil
}

// CheckTarHead checks that a file starts with a tar header, as an image layout does.
func CheckTarHead(b []byte, final bool) (done bool, err error) {
	if len(b) < 512 {
		if final {
			return false, errors.New("too short to be a tar file")
		}
		return false, nil
	}
	if _, err := tar.NewReader(bytes.NewReader(b[:512])).Next(); err != nil {
		return false, errors.New("not a tar file: it doesn't start with a tar header")
	}
	return true, nil
}

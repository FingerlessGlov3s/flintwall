package dns

import (
	"encoding/pem"
	"errors"
	"fmt"
	"path/filepath"

	"flintwall.org/flintwall/internal/safefs"
)

// maxBundleBytes is the largest CA bundle read: a system bundle is a few hundred kilobytes.
const maxBundleBytes = 8 << 20

// readBundle reads the TLS bundle at a path the operator wrote, as root, for a copy into the resolver's
// directory. It follows a link at the name (the system bundle's name is one on some images),
// then reads the target only if it is a regular file of a sane size, without waiting on a FIFO or reading
// a device. What was read must be certificates and nothing else, so a key or a secret file's text is
// never copied into a directory the resolver's user can read.
func readBundle(path string) ([]byte, error) {
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, err
	}
	b, err := safefs.ReadFile(real, maxBundleBytes)
	if err != nil {
		return nil, err
	}
	clean, err := certificateBlocks(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return clean, nil
}

// certificateBlocks requires at least one PEM block and every block a certificate, and returns those
// blocks alone, encoded again: text before, between and after them, and a block's headers, are left out,
// so nothing but certificates is copied.
func certificateBlocks(b []byte) ([]byte, error) {
	var out []byte
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" && blk.Type != "TRUSTED CERTIFICATE" {
			return nil, fmt.Errorf("holds a %s block, and a bundle holds certificates only", blk.Type)
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: blk.Type, Bytes: blk.Bytes})...)
	}
	if len(out) == 0 {
		return nil, errors.New("holds no certificate")
	}
	return out, nil
}

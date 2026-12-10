package recon

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
)

// File is what an action declared with Result "file" answers when it has a file for the caller to
// keep. The engine takes it out of the answer and gives the caller a download ticket, so the file is
// read from Open as the download is written and the core never holds it whole.
type File struct {
	// Name is the name the caller is told to save it under. The download route holds it to
	// letters, digits, dot, dash and underscore.
	Name string
	// Size is the length in bytes. A reader that gives a different number of bytes fails the download.
	Size int64
	// SHA256 is the hex hash of the contents, when the action knows it without reading the file twice.
	SHA256 string
	// ContentType defaults to application/octet-stream.
	ContentType string
	// Open starts one read of the contents. It is called once for each download.
	Open func() (io.ReadCloser, error)
	// Info is more the answer says beside the file: counts, notes.
	Info map[string]any
	// Secret says the contents hold or protect a secret. It is for the audit record.
	Secret bool
}

// BytesFile is a file held in memory, for an export that is small (a list of leases, a CSV): the hash and
// length are those of data.
func BytesFile(name, contentType string, data []byte, info map[string]any) *File {
	sum := sha256.Sum256(data)
	return &File{Name: name, Size: int64(len(data)), SHA256: hex.EncodeToString(sum[:]), ContentType: contentType, Info: info,
		Open: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(data)), nil }}
}

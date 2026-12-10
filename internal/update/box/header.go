package box

import (
	"bytes"
	"fmt"
	"io"

	"flintwall.org/flintwall/internal/update/release"
)

// VerifyHeader checks the fixed part of a release that is still being uploaded: the format, a signature
// from a key this box trusts for images, the key chain and the manifest. It reads only the first
// release.PayloadOffset bytes, into memory, and never the payload, so a partial file is refused as soon
// as it holds its header and nothing past a bad header is ever received (A-1521). A file shorter than the
// header is not a verdict: it returns nil and false.
func (u *Updater) VerifyHeader(path string) (h *release.Header, complete bool, err error) {
	f, err := openNoFollow(path)
	if err != nil {
		return nil, false, fmt.Errorf("%s: opening the upload: %w", release.ErrFormat, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if !st.Mode().IsRegular() {
		return nil, false, fmt.Errorf("%s: %s isn't a regular file", release.ErrFormat, path)
	}
	buf, err := io.ReadAll(io.LimitReader(f, release.PayloadOffset))
	if err != nil {
		return nil, false, err
	}
	if len(buf) >= release.HeaderSize {
		if _, err := release.ReadFormat(buf[:release.HeaderSize]); err != nil {
			return nil, false, err
		}
	}
	if len(buf) < release.PayloadOffset {
		return nil, false, nil
	}
	set, _, err := u.P.Trust()
	if err != nil {
		return nil, false, err
	}
	h, err = release.Open(bytes.NewReader(buf), set)
	if err == nil {
		err = h.CheckArch(u.Arch)
	}
	if err != nil {
		return nil, true, err
	}
	return h, true, nil
}

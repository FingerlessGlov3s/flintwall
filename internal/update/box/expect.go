package box

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"

	"flintwall.org/flintwall/internal/update/release"
)

// ErrIndexMatch is a file that is not the one the index offered (A-1395).
const ErrIndexMatch = "E-UPDATE-INDEX-MATCH"

// Expect is the index entry a downloaded release was fetched for. The index key and the release key
// are different keys: a holder of the first could list a genuine old file under a new version, so the
// file must say, under the second key's signature, that it is what the entry says.
type Expect struct {
	SHA256  string // of the whole file, hex
	Version string
	Channel string
	Arch    string // empty takes the box's own, which Verify already requires
}

func (e *Expect) checkHash(r io.ReaderAt, size int64) error {
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(r, 0, size)); err != nil {
		return fmt.Errorf("reading the release to check its hash: %w", err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	if !strings.EqualFold(got, e.SHA256) {
		return fmt.Errorf("%s: the file's SHA-256 is %s, and the index offered %s: refused", ErrIndexMatch, got, strings.ToLower(e.SHA256))
	}
	return nil
}

func (e *Expect) checkManifest(m *release.Manifest) error {
	var bad []string
	if e.Version != "" && m.Version != e.Version {
		bad = append(bad, fmt.Sprintf("version %s, the index offered %s", m.Version, e.Version))
	}
	if e.Channel != "" && m.Channel != e.Channel {
		bad = append(bad, fmt.Sprintf("channel %s, the index offered %s", m.Channel, e.Channel))
	}
	if e.Arch != "" && m.Arch != e.Arch {
		bad = append(bad, fmt.Sprintf("architecture %s, the index offered %s", m.Arch, e.Arch))
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s: the file is %s: refused", ErrIndexMatch, strings.Join(bad, "; "))
	}
	return nil
}

// DownloadDirName is the directory of staging the updater's own user downloads into (and the core
// makes, owned by that user). It belongs to no boot environment, and a sweep of staging must leave a
// partial download in it for the next try to resume.
const DownloadDirName = "download"

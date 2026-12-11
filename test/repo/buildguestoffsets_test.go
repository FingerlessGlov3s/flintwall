package repotest

import (
	"regexp"
	"strconv"
	"testing"

	"flintwall.org/flintwall/internal/update/release"
)

// The release build's guest script (test/ci/vm-build-guest.sh) hashes the update file without its signature
// blocks, by byte offset, so that a signature that varied can be told from a build that did. Its two offsets are the
// format's: this keeps them from drifting apart if the file's layout ever moves.
func TestBuildGuestKnowsWhereTheUpdateFilesSignaturesEnd(t *testing.T) {
	script := readFile(t, "test/ci/vm-build-guest.sh")
	get := func(name string) int {
		m := regexp.MustCompile(`(?m)^` + name + `=(\d+)$`).FindStringSubmatch(script)
		if m == nil {
			t.Fatalf("vm-build-guest.sh has no %s=<number> line", name)
		}
		n, _ := strconv.Atoi(m[1])
		return n
	}
	if got := get("FWI_HEADER"); got != release.HeaderSize {
		t.Errorf("FWI_HEADER is %d, the format's header is %d bytes", got, release.HeaderSize)
	}
	if got := get("FWI_KEYCHAIN_OFFSET"); got != release.KeychainOffset {
		t.Errorf("FWI_KEYCHAIN_OFFSET is %d, the key chain starts at byte %d", got, release.KeychainOffset)
	}
}

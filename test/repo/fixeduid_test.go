package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"testing"
)

// Fixed uids are chosen by hand in image/build/build-rootfs.sh, because a file's owner outlives the
// image or a firewall rule matches the uid. Two branches that each pick a free uid can pick the same
// one, and each branch's own check (against the packages' passwd) passes. This test fails when two
// assignments share a number, so the clash shows up when the second branch merges, not at image build.

// uidAssign matches NAME_UID=123 at the start of a line.
var uidAssign = regexp.MustCompile(`(?m)^([A-Z][A-Z0-9_]*_UID)=([0-9]+)\s*(?:#.*)?$`)

// duplicateUIDs returns, for each uid used by more than one variable, the sorted variable names.
func duplicateUIDs(script string) map[int][]string {
	byUID := map[int][]string{}
	for _, m := range uidAssign.FindAllStringSubmatch(script, -1) {
		n, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		byUID[n] = append(byUID[n], m[1])
	}
	out := map[int][]string{}
	for n, names := range byUID {
		if len(names) > 1 {
			sort.Strings(names)
			out[n] = names
		}
	}
	return out
}

func TestFixedUIDsAreDistinct(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "image", "build", "build-rootfs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	if len(uidAssign.FindAllStringSubmatch(string(b), -1)) == 0 {
		t.Fatal("found no NAME_UID=number lines: this check isn't checking anything")
	}
	for n, names := range duplicateUIDs(string(b)) {
		t.Errorf("uid %d is assigned to more than one account in build-rootfs.sh: %v", n, names)
	}
}

// The check can fail: a clash is found, and distinct uids and a comment are left alone.
func TestFixedUIDCheckCanFail(t *testing.T) {
	clash := "WEB_UID=994\nUPDATE_UID=994\nCTR_UID=991\n"
	got := duplicateUIDs(clash)
	if len(got) != 1 || len(got[994]) != 2 || got[994][0] != "UPDATE_UID" || got[994][1] != "WEB_UID" {
		t.Errorf("a shared uid was not found: %v", got)
	}
	if got := duplicateUIDs("WEB_UID=988  # the web service\nCAP_UID=989\n# OLD_UID=988\n"); len(got) != 0 {
		t.Errorf("distinct uids and a comment reported as a clash: %v", got)
	}
}

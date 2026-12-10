package repotest

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/commit"
)

// The OS tests' NEVER_COMMITTED (test/os/lib.sh) removes the box's master key to make a first boot.
// Since A-1285 the core makes no new key while any secret store it opens holds a secret, so a store
// left behind holds the next core locked and refuses every first config with a user in it: OS test
// 13 failed that way when the HA pair key's store was added to the list and the helper wasn't. This
// keeps the helper removing every store the core lists.
func TestNeverCommittedRemovesEverySecretStore(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "test", "os", "lib.sh"))
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`(?m)^NEVER_COMMITTED='([^']*)'`).FindSubmatch(data)
	if line == nil {
		t.Fatal("test/os/lib.sh has no NEVER_COMMITTED line")
	}
	helper := string(line[1])
	if !strings.Contains(helper, "/var/lib/flintwall/keys") {
		t.Fatal("NEVER_COMMITTED no longer removes the master key: this test's premise is gone, so look at it again")
	}
	var removed []string
	for _, cmd := range regexp.MustCompile(`rm -rf ([^;]*)`).FindAllStringSubmatch(helper, -1) {
		removed = append(removed, strings.Fields(cmd[1])...)
	}
	for _, store := range commit.SecretStores("/config") {
		store = filepath.ToSlash(store)
		covered := false
		for _, r := range removed {
			if store == r || strings.HasPrefix(store, strings.TrimSuffix(r, "/")+"/") {
				covered = true
			}
		}
		if !covered {
			t.Errorf("NEVER_COMMITTED in test/os/lib.sh removes the master key and leaves the secret store %s (or %s): the core would make no new key", store, path.Dir(store))
		}
	}
}

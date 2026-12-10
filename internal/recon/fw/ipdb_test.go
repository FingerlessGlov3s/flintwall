package fw

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// The core's cap on a database file is the helper's MAX_DATABASE_FILE: they are derived from the
// helper's address-space limit, and one moved alone puts a database the helper cannot load in the
// core's hands.
func TestDatabaseCapMatchesTheHelper(t *testing.T) {
	src, err := os.ReadFile("../../../rust/connlog/src/sys.rs")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`MAX_DATABASE_FILE: u64 = (\d+) << (\d+);`).FindSubmatch(src)
	if m == nil {
		t.Fatal("MAX_DATABASE_FILE is not in the helper's source")
	}
	a, _ := strconv.ParseUint(string(m[1]), 10, 64)
	s, _ := strconv.ParseUint(string(m[2]), 10, 64)
	if got := a << s; got != maxDatabaseBytes {
		t.Fatalf("the helper takes %d bytes a file and the core sends up to %d", got, uint64(maxDatabaseBytes))
	}
}

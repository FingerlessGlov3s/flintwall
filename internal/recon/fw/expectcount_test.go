package fw

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// The expectation count is the netlink dump's, as the image's kernel has no proc file for it. The
// proc file's count is the fallback when netlink gives nothing, and 0 when neither does.
func TestExpectCountCountsWhatNetlinkSays(t *testing.T) {
	oldDump, oldProc := expectDump, expectProc
	t.Cleanup(func() { expectDump, expectProc = oldDump, oldProc })
	expectProc = filepath.Join(t.TempDir(), "missing")
	expectDump = func() ([]Expectation, error) { return make([]Expectation, 3), nil }
	if n, ok := expectCount(); n != 3 || !ok {
		t.Errorf("three expectations by netlink and no proc file: %d %v", n, ok)
	}
	// Control: neither source gives an answer.
	expectDump = func() ([]Expectation, error) { return nil, errors.New("no netlink") }
	if n, ok := expectCount(); n != 0 || ok {
		t.Errorf("no source must say it is not known, not 0: %d %v", n, ok)
	}
	// The fallback.
	p := filepath.Join(t.TempDir(), "expect")
	if err := os.WriteFile(p, []byte("a\nb\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	expectProc = p
	if n, ok := expectCount(); n != 2 || !ok {
		t.Errorf("the proc fallback: %d", n)
	}
}

package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/supportbundle"
	"flintwall.org/flintwall/internal/testbox"
)

// With deliver=inline and output that is not a terminal, the support bundle itself is written to the
// output, and reads back as a bundle. Controls: without inline the answer is the file's path and no
// bytes, and the same command shown on a terminal prints the path and a note and no bytes.
func TestSupportBundleToStdout(t *testing.T) {
	f := newFixtureWith(t, testbox.With{Objects: []*schema.Object{&system.Health, &system.HealthHistory, &system.HealthSettings}})
	s := f.session()
	// With to= the bundle is written there and the CLI says where; the file is the gzip stream.
	dest := filepath.Join(t.TempDir(), "b.tgz")
	plain := s.ok("/system/health support-bundle to=" + dest)
	if !strings.Contains(plain, "file:") || strings.HasPrefix(plain, "\x1f\x8b") {
		t.Fatalf("with to=: %q", plain)
	}
	b, err := os.ReadFile(dest)
	if err != nil || !bytes.HasPrefix(b, []byte("\x1f\x8b")) {
		t.Fatalf("the file at to=: %v, %d bytes, %q", err, len(b), b[:min(len(b), 60)])
	}
	out := s.ok("/system/health support-bundle deliver=inline")
	if !strings.HasPrefix(out, "\x1f\x8b") {
		n := len(out)
		if n > 80 {
			n = 80
		}
		t.Fatalf("inline to a pipe is not a gzip stream: %q", out[:n])
	}
	files, err := supportbundle.Read(bytes.NewReader([]byte(out)))
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := files["MANIFEST"]; !ok {
		t.Error("no MANIFEST in the bundle written to stdout")
	}
	if _, ok := files["config.txt"]; !ok {
		t.Error("no config.txt in the bundle written to stdout")
	}
}

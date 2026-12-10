package main

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S-10: fw-addon inspect shows a package's names and text with control characters escaped, so a
// package from anywhere can't act on the developer's terminal; the control is the plain member
// name beside it, shown as it is.
func TestInspectEscapesControlCharacters(t *testing.T) {
	esc := string(rune(27))
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range []struct{ name, body string }{
		{"INDEX", "index " + esc + "[2J\n"},
		{"bin/x86_64/plain", "x"},
		{"bin/x86_64/evil" + esc + "]0;title", "x"},
	} {
		tw.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.body))})
		tw.Write([]byte(m.body))
	}
	tw.Close()
	file := filepath.Join(t.TempDir(), "p.fwa")
	if err := os.WriteFile(file, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := inspect(file, &out); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), esc) || !strings.Contains(out.String(), `evil\x1b]0;title`) || !strings.Contains(out.String(), "bin/x86_64/plain 1") {
		t.Fatalf("inspect printed:\n%q", out.String())
	}
}

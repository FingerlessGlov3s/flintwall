//go:build linux

package dhcp

import (
	"os"
	"strings"
	"testing"
)

func appendLog(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

// A last line with no line end yet is read once, when it is whole, and not again from the
// top on the next read. The control is the lines that did end, which are read once each.
func TestReadLogWaitsForTheEndOfALine(t *testing.T) {
	dir := t.TempDir()
	p := &proc{o: Options{Paths: Paths{RunDir: dir}}}
	path := p.o.Paths.LogFile("wan0/6")
	appendLog(t, path, "one\ntwo\npart")
	lines, off := p.ReadLog("wan0/6", 0)
	if strings.Join(lines, "|") != "one|two" || off != 8 {
		t.Fatalf("first read: %q, offset %d (want one|two, 8)", lines, off)
	}
	// Nothing new: nothing comes back, and the offset stays.
	lines, off2 := p.ReadLog("wan0/6", off)
	if len(lines) != 0 || off2 != off {
		t.Fatalf("a read with nothing new: %q, offset %d", lines, off2)
	}
	appendLog(t, path, "ial\nlast\n")
	lines, off = p.ReadLog("wan0/6", off)
	if strings.Join(lines, "|") != "partial|last" || off != int64(len("one\ntwo\npartial\nlast\n")) {
		t.Fatalf("after the line ended: %q, offset %d", lines, off)
	}
	// A new, shorter file is read from the top.
	os.WriteFile(path, []byte("new\n"), 0o600)
	lines, off = p.ReadLog("wan0/6", off)
	if strings.Join(lines, "|") != "new" || off != 4 {
		t.Fatalf("a replaced file: %q, offset %d", lines, off)
	}
}

// A line longer than the buffer is skipped past, and the lines after it are read.
func TestReadLogSkipsAHugeLine(t *testing.T) {
	dir := t.TempDir()
	p := &proc{o: Options{Paths: Paths{RunDir: dir}}}
	path := p.o.Paths.LogFile("wan0/4")
	appendLog(t, path, "before\n"+strings.Repeat("x", 3<<20)+"\nafter\n")
	lines, off := p.ReadLog("wan0/4", 0)
	if len(lines) < 2 || lines[0] != "before" || lines[len(lines)-1] != "after" {
		t.Fatalf("%d lines, first %q, last %q", len(lines), lines[0], lines[len(lines)-1])
	}
	st, _ := os.Stat(path)
	if off != st.Size() {
		t.Errorf("offset %d, file %d", off, st.Size())
	}
	// A second read finds nothing new and does not go back to the top.
	if lines, o2 := p.ReadLog("wan0/4", off); len(lines) != 0 || o2 != off {
		t.Errorf("second read: %d lines, offset %d", len(lines), o2)
	}
}

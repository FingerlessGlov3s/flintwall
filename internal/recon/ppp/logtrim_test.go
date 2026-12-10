package ppp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Lines pppd wrote after the last read must survive the trim.
func TestTrimLogKeepsWhatWasNotRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.log")
	read := strings.Repeat("sent [LCP ConfReq]\n", 60000) // about 1.1 MiB, read already
	late := "LCP: peer authentication failed: auth failed\nLocal IP address 192.0.2.7\n"
	if err := os.WriteFile(path, []byte(read+late), 0o600); err != nil {
		t.Fatal(err)
	}
	off := int64(len(read))
	if err := trimLog(path, off); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(b)) < off || string(b[off:]) != late {
		t.Fatalf("the lines written after the last read are %q, want %q", tail(b, off), late)
	}
}

// Control: with nothing unread, the log does give its space back (on a file system that can).
func TestTrimLogFreesWhatWasRead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.log")
	read := strings.Repeat("x", 1<<20+4096)
	if err := os.WriteFile(path, []byte(read), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := trimLog(path, int64(len(read))); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() != 0 && statBlocks(st) > 64 {
		t.Errorf("size %d with %d 512-byte blocks used: nothing was given back", st.Size(), statBlocks(st))
	}
}

func TestTrimWholeLeavesUnreadAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.log")
	os.WriteFile(path, []byte("readunread"), 0o600)
	f, _ := os.OpenFile(path, os.O_WRONLY, 0)
	defer f.Close()
	if err := trimWhole(f, 4); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "readunread" {
		t.Errorf("cut with unread bytes: %q", b)
	}
	if err := trimWhole(f, 10); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); len(b) != 0 {
		t.Errorf("not cut with everything read: %q", b)
	}
}

func tail(b []byte, off int64) string {
	if int64(len(b)) <= off {
		return ""
	}
	return string(b[off:])
}

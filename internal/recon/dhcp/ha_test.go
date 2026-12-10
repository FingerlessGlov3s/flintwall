package dhcp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type runningProc struct {
	Proc
	up map[string]bool
}

func (p runningProc) Running(key string) (int, bool) { return 1, p.up[key] }

// The peer's lease file is written for dhcpcd, dated when the peer's was, on both families, and
// read back the same; while dhcpcd runs for that client its own file stays (the control), and a
// name that would leave dhcpcd's directory is refused (A-394).
func TestWANLeaseFiles(t *testing.T) {
	dir := t.TempDir()
	p := runningProc{up: map[string]bool{}}
	s := &Subsystem{o: Options{DBDir: dir}, proc: p}
	at := time.Date(2026, 11, 7, 11, 0, 0, 0, time.UTC)
	for _, fam := range []int{4, 6} {
		data := []byte{byte(fam), 1, 2, 3}
		if ok, err := s.PutWANLease("wan0", fam, data, at); !ok || err != nil {
			t.Fatalf("family %d: written %v, %v", fam, ok, err)
		}
		got, when, ok := s.WANLease("wan0", fam)
		if !ok || !bytes.Equal(got, data) || !when.Equal(at) {
			t.Errorf("family %d: read back %v %v %v", fam, got, when, ok)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "wan0.lease6")); err != nil {
		t.Errorf("dhcpcd's IPv6 lease file isn't where dhcpcd reads it: %v", err)
	}
	p.up[Key("wan0", 4)] = true
	if ok, _ := s.PutWANLease("wan0", 4, []byte("other"), at); ok {
		t.Error("a running dhcpcd's lease file was overwritten")
	}
	if err := s.RemoveWANLease("wan0", 4); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.WANLease("wan0", 4); !ok {
		t.Error("a running dhcpcd's lease file was removed")
	}
	if err := s.RemoveWANLease("wan0", 6); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := s.WANLease("wan0", 6); ok {
		t.Error("the IPv6 lease file stayed after a remove")
	}
	for _, bad := range []string{"../etc", "", "..", `a\b`} {
		if _, err := s.PutWANLease(bad, 4, []byte("x"), at); err == nil {
			t.Errorf("%q was written", bad)
		}
	}
}

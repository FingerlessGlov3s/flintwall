package tz

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestNextTransitionAcrossDST(t *testing.T) {
	lon, err := time.LoadLocation("Europe/London")
	if err != nil {
		t.Skip("no zone database")
	}
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	at, off, ok := Next(lon, from)
	if !ok || off != 3600 || !at.Equal(time.Date(2026, 3, 29, 1, 0, 0, 0, time.UTC)) {
		t.Errorf("London: %v %d %v", at, off, ok)
	}
	// Control: a zone without daylight saving has no transition.
	if _, _, ok := Next(time.UTC, from); ok {
		t.Error("UTC has no transition")
	}
}

func TestValidate(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "Europe"), 0o755)
	os.WriteFile(filepath.Join(dir, "Europe", "London"), []byte("TZif2...."), 0o644)
	os.WriteFile(filepath.Join(dir, "notzone"), []byte("hello"), 0o644)
	if err := Validate(dir, "Europe/London"); err != nil {
		t.Errorf("a real zone: %v", err)
	}
	// Names with an x or a 0 are zones too. Control: the deny cases stay.
	for _, n := range []string{"Europe/Luxembourg", "America/Mexico_City", "America/Phoenix", "America/Halifax", "Etc/GMT+10", "Etc/GMT0", "Asia/Tokyo"} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o755)
		os.WriteFile(filepath.Join(dir, n), []byte("TZif2...."), 0o644)
		if err := Validate(dir, n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
	for _, bad := range []string{"", "../etc/passwd", "/etc/passwd", "Europe", "Europe/Nowhere", "notzone", "a b", "Europe\\London", "Europe/Lon\x00don"} {
		if Validate(dir, bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

// The zone is read again after the TTL with no restart (A-1421), and not before it.
func TestReaderFollowsTheFileAfterTheTTL(t *testing.T) {
	t.Setenv("TZ", "")
	os.Unsetenv("TZ")
	dir := t.TempDir()
	write := func(name string) {
		os.WriteFile(filepath.Join(dir, "localtime"), zoneBytes(t, name), 0o644)
	}
	now := time.Date(2026, 7, 1, 12, 0, 0, 0, time.UTC)
	r := &Reader{Path: filepath.Join(dir, "localtime"), Now: func() time.Time { return now }}
	write("Europe/London")
	_, off := now.In(r.Location()).Zone()
	if off != 3600 {
		t.Fatalf("London in July: %d", off)
	}
	write("America/New_York")
	if _, off := now.In(r.Location()).Zone(); off != 3600 {
		t.Errorf("re-read before the TTL: %d", off)
	}
	now = now.Add(11 * time.Second)
	if _, off := now.In(r.Location()).Zone(); off != -4*3600 {
		t.Errorf("not re-read after the TTL: %d", off)
	}
}

// zoneBytes is a zone's file, from the system's database or Go's own zip of it.
func zoneBytes(t *testing.T, name string) []byte {
	t.Helper()
	if b, err := os.ReadFile(filepath.Join("/usr/share/zoneinfo", name)); err == nil {
		return b
	}
	zr, err := zip.OpenReader(filepath.Join(runtime.GOROOT(), "lib", "time", "zoneinfo.zip"))
	if err != nil {
		t.Skip("no zone database")
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.Name == name {
			rc, _ := f.Open()
			defer rc.Close()
			b, _ := io.ReadAll(rc)
			return b
		}
	}
	t.Skip("no such zone")
	return nil
}

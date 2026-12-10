//go:build linux

package tool

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

// A saved capture is listed, downloaded and deleted after the core restarts, before any capture has
// run: the capture user is resolved when first needed. Controls: a file root owns is refused, and
// with a capture user that can't be resolved nothing is accepted, root's files included. Needs root
// to give the file to another user, so it runs in the lab.
func TestSavedCapturesSurviveARestart(t *testing.T) {
	testenv.NeedRoot(t, "to hand a file to the capture user")
	dir := t.TempDir()
	opts := Options{Tcpdump: "tcpdump", CaptureDir: dir, CaptureUser: "64999:64999", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Free: func(string) (int64, error) { return 500 << 20, nil }}
	// The first core saves a capture.
	first := New(opts)
	if _, err := first.captureCred(); err != nil {
		t.Fatal(err)
	}
	if err := first.writeSidecar(sidecar{Name: "kept", User: "alice", Interface: "any", Command: "tcpdump", Start: time.Now().Add(-time.Minute), End: time.Now(), StoppedBy: "count"}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "kept.pcap"), []byte("p"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(filepath.Join(dir, "kept.pcap"), 64999, 64999); err != nil {
		t.Fatal(err)
	}
	// A file root owns is not the capture user's.
	if err := os.WriteFile(filepath.Join(dir, "planted.json"), []byte(`{"user":"x","interface":"any"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	// The core restarts: a new subsystem over the same directory, and nothing has run yet.
	second := New(opts)
	l := mustList(t, second)
	if len(l) != 1 || l[0]["name"] != "kept" {
		t.Fatalf("after a restart the list is %v, want the one saved capture and not the planted file", l)
	}
	f, _, err := openNoFollow(filepath.Join(dir, "kept.pcap"), second.owner())
	if err != nil {
		t.Fatalf("download after a restart: %v", err)
	}
	f.Close()
	// An unresolvable capture user refuses everything.
	opts.CaptureUser = "no-such-capture-user"
	third := New(opts)
	if l := mustList(t, third); len(l) != 0 {
		t.Errorf("with no capture user the list is %v, want nothing", l)
	}
	if _, _, err := openNoFollow(filepath.Join(dir, "planted.json"), third.owner()); err == nil {
		t.Error("a file of root's was opened with no capture user")
	}
}

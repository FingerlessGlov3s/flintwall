//go:build linux

package chrony

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"flintwall.org/flintwall/internal/testenv"
)

func uidOf(t *testing.T, p string) uint32 {
	t.Helper()
	fi, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Sys().(*syscall.Stat_t).Uid
}

// Chronyd starts as root from a config in its directory, and the core writes that config
// there. Links chronyd's user plants at the names the core writes are not followed, and what root
// writes and root's chronyd reads (the config, the sources, the log it opens) is in a directory only
// root can change; chronyd's user has a directory of its own for what it writes.
func TestChronyDirectoryLinksAreNotFollowed(t *testing.T) {
	testenv.NeedRoot(t, "the directory belongs to another user")
	base := t.TempDir()
	dir := filepath.Join(base, "ntp")
	// As the core before this left it: the whole directory chronyd's user's, sources too.
	for _, d := range []string{dir, filepath.Join(dir, "sources")} {
		os.MkdirAll(d, 0o750)
		os.Chown(d, 65534, 65534)
	}
	victims := map[string]string{}
	plant := map[string]string{"conf": "chrony.conf.new", "sources": "sources/flintwall.sources.new", "model": "conf.model.new", "allowed": "allowed.new",
		"conf itself": "chrony.conf", "sources itself": "sources/flintwall.sources"}
	for n, at := range plant {
		v := filepath.Join(base, "victim-"+n)
		os.WriteFile(v, []byte("root's own\n"), 0o600)
		victims[n] = v
		if err := os.Symlink(v, filepath.Join(dir, at)); err != nil {
			t.Fatal(err)
		}
	}
	s := New(Options{Dir: dir, User: "nobody", Chronyd: "/bin/false", Chronyc: "/bin/true"})
	src := row{path: "/system/ntp/client/server", fields: map[string]any{"address": "2001:db8::123"}}
	st, err := s.Desired(effective(t, src))
	if err != nil {
		t.Fatal(err)
	}
	// chronyd is /bin/false, so the start fails: everything before it is what is tested.
	err = s.Apply(context.Background(), s.Plan(st, nil))
	if err == nil {
		t.Fatal("a chronyd that is /bin/false started")
	}
	for n, v := range victims {
		b, _ := os.ReadFile(v)
		if !bytes.Equal(b, []byte("root's own\n")) || uidOf(t, v) != 0 {
			t.Errorf("%s: the link's target was written or given away: %q uid %d", n, b, uidOf(t, v))
		}
	}
	// Positive control: the config was written.
	conf, err := os.ReadFile(filepath.Join(dir, "chrony.conf"))
	if err != nil || !bytes.Contains(conf, []byte("sourcedir")) {
		t.Fatalf("the config wasn't written: %v", err)
	}
	// What root writes and root's chronyd reads is in directories only root can change.
	cmd := s.daemon().Command
	logPath := cmd[slices.Index(cmd, "-l")+1]
	confPath := cmd[slices.Index(cmd, "-f")+1]
	for _, p := range []string{filepath.Dir(confPath), filepath.Dir(logPath), filepath.Join(dir, "sources")} {
		if uid := uidOf(t, p); uid != 0 {
			t.Errorf("%s, where root's files are, is uid %d", p, uid)
		}
	}
	if uid := uidOf(t, confPath); uid != 0 {
		t.Errorf("the config root's chronyd reads is uid %d", uid)
	}
	// Positive control: chronyd's user has its own directory, for its pid file and socket.
	if uid := uidOf(t, filepath.Dir(s.daemon().PIDFile)); uid != 65534 {
		t.Errorf("chronyd's pid file directory is uid %d, not its user's", uid)
	}
}

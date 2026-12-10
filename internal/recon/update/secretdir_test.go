package update

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fixedSecret []byte

func (f fixedSecret) Get(string) ([]byte, error) { return f, nil }

// holds says whether any file under dir holds the bytes given.
func holds(t *testing.T, dir string, b []byte) bool {
	t.Helper()
	found := false
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if got, _ := os.ReadFile(p); bytes.Contains(got, b) {
				found = true
			}
		}
		return nil
	})
	return found
}

// The proxy's password was written in the clear to a file on the pool (the update directory or
// the updater's download directory), for every check and download try, where a crash or a power cut
// leaves it and a copy-on-write pool keeps its blocks. It goes to SecretDir, a tmpfs, and nowhere on
// the pool. Control: with no SecretDir the file is found on the pool by the same walk.
func TestProxyPasswordIsNotWrittenToThePool(t *testing.T) {
	pw := []byte("correct horse battery staple")
	pool, secret := t.TempDir(), filepath.Join(t.TempDir(), "update-secret")
	st := Settings{Channel: "testing", PasswordRef: "ref"}

	s := New(Options{FWUpdate: "fw-update", Dir: pool, Secrets: fixedSecret(pw), SecretDir: secret,
		ExecUpdater: func(context.Context, string, ...string) ([]byte, []byte, error) { return nil, nil, nil }})
	args, cleanup, err := s.checkArgs(st, []string{"https://198.51.100.1/"})
	if err != nil {
		t.Fatal(err)
	}
	var file string
	for i, a := range args {
		if a == "-proxy-password-file" {
			file = args[i+1]
		}
	}
	if file == "" || filepath.Dir(file) != filepath.Clean(secret) {
		t.Fatalf("the password file is %q, not in %s", file, secret)
	}
	if got, _ := os.ReadFile(file); !bytes.Equal(got, pw) {
		t.Errorf("the file holds %q", got)
	}
	if holds(t, pool, pw) {
		t.Error("the password is on the pool")
	}
	cleanup()
	if _, err := os.Stat(file); err == nil {
		t.Error("the password file stayed after the run")
	}

	// The control: the same call with no SecretDir leaves it on the pool, so the walk can see it.
	s2 := New(Options{FWUpdate: "fw-update", Dir: pool, Secrets: fixedSecret(pw)})
	args, cleanup2, err := s2.checkArgs(st, []string{"https://198.51.100.1/"})
	if err != nil || !strings.Contains(strings.Join(args, " "), "-proxy-password-file") {
		t.Fatal(err, args)
	}
	if !holds(t, pool, pw) {
		t.Error("control: with no SecretDir the walk didn't find the file, so the test above can't fail")
	}
	cleanup2()
}

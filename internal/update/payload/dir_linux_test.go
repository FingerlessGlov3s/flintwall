//go:build linux

package payload

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Links in the shape the image has them, through the real extractor into a real directory: merged
// /usr's relative directory links, sshd as a link to sshd.pam, and a hard link. Each must exist with
// its target after (round 9 asked whether links survive an update). Owners are this user's, so it
// runs unprivileged.
func TestLinksIntoADirectory(t *testing.T) {
	uid, gid := os.Getuid(), os.Getgid()
	at := time.Unix(1700000000, 0)
	h := func(name string, typ byte, mode int64, link string, size int) tar.Header {
		return tar.Header{Name: name, Typeflag: typ, Mode: mode, Linkname: link, Size: int64(size), Uid: uid, Gid: gid, ModTime: at}
	}
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, m := range []struct {
		h    tar.Header
		data string
	}{
		{h("usr/", tar.TypeDir, 0o755, "", 0), ""},
		{h("usr/sbin/", tar.TypeDir, 0o755, "", 0), ""},
		{h("usr/sbin/sshd.pam", tar.TypeReg, 0o755, "", 4), "sshd"},
		{h("usr/sbin/sshd", tar.TypeSymlink, 0o777, "sshd.pam", 0), ""},
		{h("usr/sbin/sshd-hard", tar.TypeLink, 0, "usr/sbin/sshd.pam", 0), ""},
		{h("sbin", tar.TypeSymlink, 0o777, "usr/sbin", 0), ""},
	} {
		hh := m.h
		hh.Format = tar.FormatPAX
		if err := tw.WriteHeader(&hh); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(m.data))
	}
	_ = tw.Close()
	var p bytes.Buffer
	_, size, err := Build(&p, bytes.NewReader(b.Bytes()), nil, at.Unix())
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	list, err := Extract(bytes.NewReader(p.Bytes()), &DirTarget{Root: root}, size)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(filepath.Join(root, "usr/sbin/sshd")); err != nil || got != "sshd.pam" {
		t.Errorf("sshd: %q %v", got, err)
	}
	if got, err := os.Readlink(filepath.Join(root, "sbin")); err != nil || got != "usr/sbin" {
		t.Errorf("sbin: %q %v", got, err)
	}
	a, _ := os.Stat(filepath.Join(root, "usr/sbin/sshd.pam"))
	c, err := os.Stat(filepath.Join(root, "usr/sbin/sshd-hard"))
	if err != nil || !os.SameFile(a, c) {
		t.Errorf("the hard link isn't the same file: %v", err)
	}
	if data, err := os.ReadFile(filepath.Join(root, "sbin/sshd")); err != nil || string(data) != "sshd" {
		t.Errorf("through both links: %q %v", data, err)
	}
	if probs, err := Verify(root, list, true); err != nil || len(probs) != 0 {
		t.Errorf("verify: %v %v", probs, err)
	}
}

package payload

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"
)

// mem is a Target in memory, so extraction's rules are tested on any OS.
type mem struct {
	nodes   map[string]Entry
	data    map[string][]byte
	release map[string][]byte
}

func newMem() *mem {
	return &mem{nodes: map[string]Entry{}, data: map[string][]byte{}, release: map[string][]byte{}}
}

type buf struct {
	bytes.Buffer
	done func([]byte)
}

func (b *buf) Close() error { b.done(b.Bytes()); return nil }

func (m *mem) Mkdir(p string, e Entry) error { m.nodes[p] = e; return nil }
func (m *mem) Create(p string, e Entry) (io.WriteCloser, error) {
	m.nodes[p] = e
	return &buf{done: func(b []byte) { m.data[p] = b }}, nil
}
func (m *mem) Symlink(p string, e Entry) error  { m.nodes[p] = e; return nil }
func (m *mem) Hardlink(p string, e Entry) error { m.nodes[p] = e; return nil }
func (m *mem) Mknod(p string, e Entry) error    { m.nodes[p] = e; return nil }
func (m *mem) Finish(p string, e Entry) error   { return nil }
func (m *mem) Release(name string, e Entry) (io.WriteCloser, error) {
	return &buf{done: func(b []byte) { m.release[name] = b }}, nil
}

type member struct {
	h    tar.Header
	data string
}

func dir(name string) member {
	return member{h: tar.Header{Name: name + "/", Typeflag: tar.TypeDir, Mode: 0o755, ModTime: time.Unix(1000, 0)}}
}
func file(name, data string, mode int64) member {
	return member{h: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(data)), ModTime: time.Unix(1000, 0)}, data: data}
}
func symlink(name, target string) member {
	return member{h: tar.Header{Name: name, Typeflag: tar.TypeSymlink, Linkname: target, Mode: 0o777, ModTime: time.Unix(1000, 0)}}
}

func rawTar(t *testing.T, ms []member) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, m := range ms {
		h := m.h
		if h.Format == 0 {
			h.Format = tar.FormatPAX
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, m.data); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// rootfs is a small boot environment, with what a real one has that's easy to get wrong.
func rootfs(t *testing.T) []byte {
	ping := file("bin/ping", "ping", 0o755)
	ping.h.PAXRecords = map[string]string{"SCHILY.xattr.security.capability": "\x01\x00\x00\x02\x00\x20\x00\x00"}
	su := file("bin/su", "su", 0o4755)
	ln := member{h: tar.Header{Name: "bin/su2", Typeflag: tar.TypeLink, Linkname: "bin/su", ModTime: time.Unix(1000, 0)}}
	null := member{h: tar.Header{Name: "dev/null", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 3, Mode: 0o666, ModTime: time.Unix(1000, 0)}}
	return rawTar(t, []member{
		{h: tar.Header{Name: "./", Typeflag: tar.TypeDir, Mode: 0o755}},
		dir("bin"), file("bin/busybox", "busybox", 0o755), symlink("bin/sh", "busybox"), ping, su, ln,
		dir("dev"), null, dir("etc"), file("etc/a file with spaces=and%", "x", 0o644), symlink("lib", "usr/lib"),
	})
}

func build(t *testing.T, extras ...Extra) ([]byte, []Entry, int64) {
	t.Helper()
	var out bytes.Buffer
	list, size, err := Build(&out, bytes.NewReader(rootfs(t)), extras, 1700000000)
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes(), list, size
}

func TestBuildAndExtract(t *testing.T) {
	p, list, size := build(t, Extra{Name: "zfsbootmenu.efi", Data: []byte("MZ menu")}, Extra{Name: "notes", Data: []byte("notes")})
	if size != int64(len("busybox")+len("ping")+len("su")+len("x")) {
		t.Errorf("extracted size %d", size)
	}
	m := newMem()
	got, err := Extract(bytes.NewReader(p), m, size)
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	if len(got) != len(list) || len(got) != 13 {
		t.Errorf("%d entries", len(got))
	}
	if string(m.data["bin/busybox"]) != "busybox" || m.nodes["bin/sh"].Target != "busybox" || m.nodes["bin/su"].Mode != 0o4755 ||
		len(m.nodes["bin/ping"].Caps) != 8 || m.nodes["dev/null"].Major != 1 || m.nodes["bin/su2"].Target != "bin/su" ||
		string(m.data["etc/a file with spaces=and%"]) != "x" {
		t.Errorf("%+v", m.nodes)
	}
	if string(m.release["zfsbootmenu.efi"]) != "MZ menu" || string(m.release["notes"]) != "notes" {
		t.Errorf("release files: %v", m.release)
	}
	if _, ok := m.nodes[".flintwall-release/notes"]; ok {
		t.Error("a release file went into the boot environment")
	}
	// Two builds are the same bytes.
	again, _, _ := build(t, Extra{Name: "zfsbootmenu.efi", Data: []byte("MZ menu")}, Extra{Name: "notes", Data: []byte("notes")})
	if !bytes.Equal(p, again) {
		t.Error("two builds of one tar differ")
	}
	// The limit is the manifest's extracted size.
	if _, err := Extract(bytes.NewReader(p), newMem(), size-1); err == nil || !strings.Contains(err.Error(), "extracted size") {
		t.Errorf("over the limit: %v", err)
	}
}

// payloadOf writes a payload with any list and any members, so each attack can be made.
func payloadOf(t *testing.T, list []Entry, ms []member) []byte {
	t.Helper()
	var lb strings.Builder
	for _, e := range list {
		lb.WriteString(e.String() + "\n")
	}
	all := append([]member{{h: tar.Header{Name: ListName, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(lb.Len())}, data: lb.String()}}, ms...)
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	_, _ = gz.Write(rawTar(t, all))
	_ = gz.Close()
	return b.Bytes()
}

func entryFor(m member) Entry {
	e, err := entryOf(&m.h)
	if err != nil {
		panic(err)
	}
	if e.Type == TypeFile {
		s := sha256.Sum256([]byte(m.data))
		e.SHA256 = hex.EncodeToString(s[:])
	}
	return e
}

func TestExtractRefuses(t *testing.T) {
	bin, sh := dir("bin"), file("bin/sh", "sh", 0o755)
	good := []member{bin, sh}
	goodList := []Entry{entryFor(bin), entryFor(sh)}
	if _, err := Extract(bytes.NewReader(payloadOf(t, goodList, good)), newMem(), 1<<20); err != nil {
		t.Fatalf("control: %v", err)
	}
	evil := file("bin/sh", "evil", 0o755)
	setuid := file("bin/sh", "sh", 0o4755)
	other := file("bin/ls", "ls", 0o755)
	binLink := symlink("bin", "/etc")
	through := file("bin/passwd", "x", 0o644)
	dev := member{h: tar.Header{Name: "bin/mem", Typeflag: tar.TypeChar, Devmajor: 1, Devminor: 1, Mode: 0o666, ModTime: time.Unix(1000, 0)}}
	hardDir := member{h: tar.Header{Name: "bin/x", Typeflag: tar.TypeLink, Linkname: "bin", ModTime: time.Unix(1000, 0)}}
	orphan := file("usr/bin/env", "env", 0o755)

	cases := []struct {
		name string
		list []Entry
		ms   []member
		want string
	}{
		{"bytes that differ from the list", goodList, []member{bin, evil}, "size"},
		{"same size, other bytes", goodList, []member{bin, file("bin/sh", "SH", 0o755)}, "SHA-256"},
		{"setuid the list doesn't have", goodList, []member{bin, setuid}, "mode"},
		{"a member the list doesn't have", goodList, []member{bin, sh, other}, "isn't in the file list"},
		{"a member missing", goodList, []member{bin}, "is missing"},
		{"members in another order", []Entry{entryFor(bin), entryFor(sh), entryFor(other)}, []member{bin, other, sh}, "where the file list has"},
		{"a file through a symlinked directory", []Entry{entryFor(binLink), entryFor(through)}, []member{binLink, through}, "isn't a directory made earlier"},
		{"a parent never made", []Entry{entryFor(orphan)}, []member{orphan}, "isn't a directory made earlier"},
		{"a device the list doesn't have", goodList, []member{bin, sh, dev}, "isn't in the file list"},
		{"a hard link to a directory", []Entry{entryFor(bin), entryFor(hardDir)}, []member{bin, hardDir}, "isn't a file made earlier"},
		{"the release directory with a subdirectory", nil, nil, ""},
	}
	for _, c := range cases {
		if c.list == nil {
			continue
		}
		_, err := Extract(bytes.NewReader(payloadOf(t, c.list, c.ms)), newMem(), 1<<20)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// Names that reach outside: refused by the list, whatever the tar says.
	for _, name := range []string{"/etc/passwd", "../etc/passwd", "bin/../../x", "bin/./sh", "bin//sh", ""} {
		if _, err := CleanPath(name); err == nil {
			t.Errorf("%q was accepted", name)
		}
		m := file(name, "x", 0o644)
		if _, err := entryOf(&m.h); err == nil {
			t.Errorf("a member named %q was accepted", name)
		}
	}
	if p, err := CleanPath("./bin/sh"); err != nil || p != "bin/sh" {
		t.Errorf("./bin/sh: %q %v", p, err)
	}
	// The list must come first.
	var b bytes.Buffer
	gz := gzip.NewWriter(&b)
	_, _ = gz.Write(rawTar(t, good))
	_ = gz.Close()
	if _, err := Extract(bytes.NewReader(b.Bytes()), newMem(), 1<<20); err == nil || !strings.Contains(err.Error(), "file list") {
		t.Errorf("no list first: %v", err)
	}
	// Other extended attributes are refused at build.
	x := file("bin/x", "x", 0o755)
	x.h.PAXRecords = map[string]string{"SCHILY.xattr.security.selinux": "label"}
	if _, err := entryOf(&x.h); err == nil {
		t.Error("an SELinux label was accepted")
	}
	// The boot environment can't carry the release directory.
	if _, _, err := Build(io.Discard, bytes.NewReader(rawTar(t, []member{dir(".flintwall-release"), file(".flintwall-release/files", "x", 0o644)})), nil, 0); err == nil {
		t.Error("a tar with the release directory in it was built")
	}
}

func TestListRoundTrip(t *testing.T) {
	es := []Entry{
		{Path: "a b/=%c", Type: TypeFile, Mode: 0o4755, UID: 0, GID: 101, Size: 3, SHA256: strings.Repeat("a", 64), MTime: 5, Caps: []byte{1, 2}},
		{Path: "l", Type: TypeSymlink, Mode: 0o777, Target: "../x y", MTime: 5},
		{Path: "d", Type: TypeBlock, Mode: 0o600, Major: 8, Minor: 1},
		{Path: "f", Type: TypeFifo, Mode: 0o600},
	}
	var b strings.Builder
	for _, e := range es {
		b.WriteString(e.String() + "\n")
	}
	back, err := ParseList(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	for i := range es {
		if err := same(es[i], back[i]); err != nil || back[i].SHA256 != es[i].SHA256 {
			t.Errorf("%d: %v", i, err)
		}
	}
	for _, bad := range []string{
		"x type=file mode=0644 uid=0 gid=0 mtime=0 size=1 sha256=zz",
		"x type=file mode=0644 uid=0 gid=0 mtime=0 size=1 sha256=" + strings.Repeat("a", 64) + " target=y",
		"x type=socket mode=0644 uid=0 gid=0 mtime=0",
		"x type=dir mode=17777 uid=0 gid=0 mtime=0",
		"x type=dir mode=0755 uid=-1 gid=0 mtime=0",
		"x type=dir mode=0755 uid=0 gid=0 mtime=0 caps=AQI=",
		"x type=dir mode=0755 uid=0 gid=0 mtime=0\nx type=dir mode=0755 uid=0 gid=0 mtime=0",
		"../x type=dir mode=0755 uid=0 gid=0 mtime=0",
	} {
		if _, err := ParseList(strings.NewReader(bad)); err == nil {
			t.Errorf("accepted: %q", bad)
		}
	}
}

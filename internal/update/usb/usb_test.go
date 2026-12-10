package usb

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type rig struct {
	t       *testing.T
	s       *Scanner
	stick   map[string]map[string]string // dev -> fs -> dir of files; "" fs is any
	mounted int
	unmount int
	fsSeen  []string
	failUm  bool
}

// mk makes a sysfs tree: name -> removable ("" for a partition, whose disk is given).
func newRig(t *testing.T) *rig {
	t.Helper()
	d := t.TempDir()
	r := &rig{t: t, stick: map[string]map[string]string{}}
	r.s = &Scanner{Sys: filepath.Join(d, "sys"), Dev: filepath.Join(d, "dev"), Base: filepath.Join(d, "run")}
	os.MkdirAll(r.s.Sys, 0o755)
	r.s.Mount = func(_ context.Context, fs, dev, dir string) error {
		r.fsSeen = append(r.fsSeen, fs)
		src, ok := r.stick[filepath.Base(dev)][fs]
		if !ok {
			return errors.New("wrong fs type, bad option, bad superblock")
		}
		r.mounted++
		ents, _ := os.ReadDir(src)
		for _, e := range ents {
			b, _ := os.ReadFile(filepath.Join(src, e.Name()))
			if e.IsDir() {
				os.MkdirAll(filepath.Join(dir, e.Name()), 0o755)
				continue
			}
			os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644)
		}
		return nil
	}
	r.s.Unmount = func(_ context.Context, dir string) error {
		r.unmount++
		if r.failUm {
			return errors.New("target is busy")
		}
		ents, _ := os.ReadDir(dir)
		for _, e := range ents {
			os.RemoveAll(filepath.Join(dir, e.Name()))
		}
		return nil
	}
	return r
}

func (r *rig) disk(name, removable string) {
	r.t.Helper()
	os.MkdirAll(filepath.Join(r.s.Sys, name), 0o755)
	os.WriteFile(filepath.Join(r.s.Sys, name, "removable"), []byte(removable+"\n"), 0o644)
}

func (r *rig) part(disk, name string) {
	r.t.Helper()
	os.MkdirAll(filepath.Join(r.s.Sys, disk, name), 0o755)
	os.WriteFile(filepath.Join(r.s.Sys, disk, name, "partition"), []byte("1\n"), 0o644)
	// /sys/class/block lists the partition at the top too.
	os.MkdirAll(filepath.Join(r.s.Sys, name), 0o755)
	os.WriteFile(filepath.Join(r.s.Sys, name, "partition"), []byte("1\n"), 0o644)
}

func (r *rig) files(dev, fs string, files map[string]string) {
	r.t.Helper()
	d := filepath.Join(r.t.TempDir(), "stick")
	os.MkdirAll(d, 0o755)
	for n, c := range files {
		if strings.HasSuffix(n, "/") {
			os.MkdirAll(filepath.Join(d, n), 0o755)
			continue
		}
		os.WriteFile(filepath.Join(d, n), []byte(c), 0o644)
	}
	if r.stick[dev] == nil {
		r.stick[dev] = map[string]string{}
	}
	r.stick[dev][fs] = d
}

func TestCandidates(t *testing.T) {
	r := newRig(t)
	r.disk("sda", "0")     // the box's own disk
	r.part("sda", "sda1")  // its partition
	r.disk("sdb", "1")     // a stick with a partition table
	r.part("sdb", "sdb1")  //   and its partition
	r.disk("sdc", "1")     // a stick formatted whole
	r.disk("loop0", "1")   // never
	r.disk("mmcblk0", "1") // a card
	r.part("mmcblk0", "mmcblk0p1")
	got, err := r.s.Candidates()
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"mmcblk0p1", "sdb1", "sdc"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("%v, want %v", got, want)
	}
	// Nothing removable is the plain refusal.
	r2 := newRig(t)
	r2.disk("sda", "0")
	if _, err := r2.s.List(context.Background()); err == nil || !strings.Contains(err.Error(), "E-UPDATE-USB") || !strings.Contains(err.Error(), "no USB volume") {
		t.Fatalf("%v", err)
	}
}

func TestListShowsOnlyReleaseNamesOnTheTopLevel(t *testing.T) {
	r := newRig(t)
	r.disk("sdb", "1")
	r.part("sdb", "sdb1")
	r.files("sdb1", "vfat", map[string]string{
		"flintwall-1.1.0-x86_64.fwi": "abc", "index.json": "{}", "index.json.minisig": "sig",
		"notes.txt": "x", "evil;name.fwi": "x", ".hidden.fwi": "x", "sub/": "",
	})
	vs, err := r.s.List(context.Background())
	if err != nil || len(vs) != 1 || vs[0].FS != "vfat" || vs[0].Error != "" {
		t.Fatalf("%+v %v", vs, err)
	}
	var names []string
	for _, f := range vs[0].Files {
		names = append(names, f.Name)
	}
	if strings.Join(names, ",") != "flintwall-1.1.0-x86_64.fwi,index.json,index.json.minisig" {
		t.Fatalf("%v", names)
	}
	if vs[0].Files[0].Size != 3 {
		t.Errorf("size %d", vs[0].Files[0].Size)
	}
	// Mounted once, unmounted once, with the read-only options in the mount command's option string.
	if r.mounted != 1 || r.unmount != 1 || !strings.Contains(MountOptions, "noexec") || !strings.Contains(MountOptions, "nosuid") || !strings.Contains(MountOptions, "nodev") || !strings.HasPrefix(MountOptions, "ro,") {
		t.Errorf("mounted %d, unmounted %d, options %q", r.mounted, r.unmount, MountOptions)
	}
}

func TestFilesystemFallbackAndNone(t *testing.T) {
	r := newRig(t)
	r.disk("sdb", "1")
	r.part("sdb", "sdb1")
	r.disk("sdc", "1")
	r.files("sdb1", "iso9660", map[string]string{"a.fwi": "x"}) // vfat fails first, then iso9660
	vs, _ := r.s.List(context.Background())
	if len(vs) != 2 || vs[0].FS != "iso9660" || vs[0].Error != "" {
		t.Fatalf("%+v", vs)
	}
	// A volume with neither says so, and the other is still listed.
	if vs[1].Dev != "sdc" || !strings.Contains(vs[1].Error, "no filesystem this box reads") {
		t.Errorf("%+v", vs[1])
	}
	if strings.Join(r.fsSeen, ",") != "vfat,iso9660,vfat,iso9660" {
		t.Errorf("tried %v", r.fsSeen)
	}
}

// A disc on a box whose kernel has no ISO 9660 driver (the mount says "No such device") is told the way
// out; a stick that is simply not FAT, or a disc the driver refuses, is not told that (UPD-USB-1).
func TestADiscWithoutTheDriverSaysWhatToDo(t *testing.T) {
	for _, c := range []struct {
		iso  string
		want bool
	}{
		{"mount: /run/flintwall/usb/sr0: No such device", true},
		{"wrong fs type, bad option, bad superblock", false},
	} {
		r := newRig(t)
		r.disk("sr0", "1")
		iso := c.iso
		base := r.s.Mount
		r.s.Mount = func(ctx context.Context, fs, dev, dir string) error {
			if fs == "iso9660" {
				return errors.New(iso)
			}
			return base(ctx, fs, dev, dir)
		}
		vs, err := r.s.List(context.Background())
		if err != nil || len(vs) != 1 {
			t.Fatalf("%v %+v", err, vs)
		}
		if got := strings.Contains(vs[0].Error, "preload-modules=all"); got != c.want {
			t.Errorf("%q: error %q, mentions preload-modules=all: %v, want %v", c.iso, vs[0].Error, got, c.want)
		}
		if !strings.Contains(vs[0].Error, "no filesystem this box reads") {
			t.Errorf("the refusal's own words are gone: %q", vs[0].Error)
		}
	}
}

func TestCopy(t *testing.T) {
	r := newRig(t)
	r.disk("sda", "0")
	r.disk("sdb", "1")
	r.part("sdb", "sdb1")
	r.files("sdb1", "vfat", map[string]string{"flintwall-1.1.0-x86_64.fwi": "release bytes", "other.fwi": "x"})
	r.files("sda", "vfat", map[string]string{"flintwall-1.1.0-x86_64.fwi": "from the box's own disk"})
	dest := filepath.Join(t.TempDir(), "flintwall-1.1.0-x86_64.fwi")
	n, err := r.s.Copy(context.Background(), "sdb1", "flintwall-1.1.0-x86_64.fwi", dest, 1<<20)
	if err != nil || n != 13 {
		t.Fatalf("%d %v", n, err)
	}
	if b, _ := os.ReadFile(dest); string(b) != "release bytes" {
		t.Fatalf("%q", b)
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o600 && os.PathSeparator == '/' {
		t.Errorf("mode %v", fi.Mode())
	}
	if r.mounted != 1 || r.unmount != 1 {
		t.Errorf("mounted %d unmounted %d", r.mounted, r.unmount)
	}

	for name, tc := range map[string]struct {
		dev, file string
		max       int64
		want      string
	}{
		"a device that isn't removable":  {"sda", "flintwall-1.1.0-x86_64.fwi", 1 << 20, "no USB volume sda"},
		"a device that is not there":     {"sdz", "flintwall-1.1.0-x86_64.fwi", 1 << 20, "no USB volume sdz"},
		"a path for a device":            {"../sda", "flintwall-1.1.0-x86_64.fwi", 1 << 20, "isn't a device name"},
		"a path for a file":              {"sdb1", "../x.fwi", 1 << 20, "isn't a release file's name"},
		"a file that isn't on the stick": {"sdb1", "gone.fwi", 1 << 20, "isn't on sdb1"},
		"a file over the staging area":   {"sdb1", "flintwall-1.1.0-x86_64.fwi", 5, "over the 5"},
		"a file that is already staged":  {"sdb1", "other.fwi", 1 << 20, ""},
	} {
		d := filepath.Join(t.TempDir(), "dest.fwi")
		if name == "a file that is already staged" {
			os.WriteFile(d, []byte("old"), 0o600)
			tc.want = "staged already"
		}
		mounted := r.unmount
		if _, err := r.s.Copy(context.Background(), tc.dev, tc.file, d, tc.max); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v (want %q)", name, err, tc.want)
		}
		if name != "a file that is already staged" {
			if _, err := os.Stat(d); err == nil {
				t.Errorf("%s: left a file", name)
			}
		}
		_ = mounted
	}
	if r.mounted != r.unmount {
		t.Errorf("%d mounts and %d unmounts: a volume was left mounted", r.mounted, r.unmount)
	}
	// A volume that won't unmount is an error, never silent.
	r.failUm = true
	if _, err := r.s.Copy(context.Background(), "sdb1", "other.fwi", filepath.Join(t.TempDir(), "o.fwi"), 1<<20); err == nil || !strings.Contains(err.Error(), "can't be unmounted") {
		t.Errorf("%v", err)
	}
}

// A name the volume turns into a link between the check and the open is not followed. The
// control is the same copy with nothing swapped.
func TestCopyDoesNotFollowALinkAtOpen(t *testing.T) {
	r := newRig(t)
	r.disk("sdb", "1")
	r.part("sdb", "sdb1")
	r.files("sdb1", "vfat", map[string]string{"flintwall-1.1.0-x86_64.fwi": "release bytes"})
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("a file of the box"), 0o600); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(t.TempDir(), "flintwall-1.1.0-x86_64.fwi")
	if _, err := r.s.Copy(context.Background(), "sdb1", "flintwall-1.1.0-x86_64.fwi", dest, 1<<20); err != nil {
		t.Fatalf("control: %v", err)
	}
	t.Cleanup(func() { beforeOpen = func(string) {} })
	swapped := false
	beforeOpen = func(p string) {
		_ = os.Remove(p)
		if err := os.Symlink(secret, p); err == nil {
			swapped = true
		}
	}
	dest2 := filepath.Join(t.TempDir(), "flintwall-1.1.0-x86_64.fwi")
	_, err := r.s.Copy(context.Background(), "sdb1", "flintwall-1.1.0-x86_64.fwi", dest2, 1<<20)
	if !swapped {
		t.Skip("no symbolic links here")
	}
	if err == nil {
		b, _ := os.ReadFile(dest2)
		t.Fatalf("a link was followed: %q was copied", b)
	}
	if _, serr := os.Stat(dest2); serr == nil {
		t.Error("a refused copy left a file")
	}
}

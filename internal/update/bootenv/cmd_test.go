package bootenv

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 8: mount refused /run/flintwall/update/be, which nothing had made. CmdZFS makes the point,
// and removes it after the unmount.
func TestCmdMountMakesItsPoint(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "run", "flintwall", "update", "be")
	var ran []string
	c := &CmdZFS{Run: func(ctx context.Context, name string, args ...string) (string, error) {
		// mount, as the kernel does, refuses a point that isn't there.
		if name == "mount" {
			if _, err := os.Stat(args[len(args)-1]); err != nil {
				return "", err
			}
		}
		ran = append(ran, name+" "+strings.Join(args, " "))
		return "", nil
	}}
	if err := c.Mount("zroot/ROOT/fw-1.1.0", dir); err != nil {
		t.Fatalf("a missing mount point: %v", err)
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		t.Fatalf("the point wasn't made: %v", err)
	} else if st.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the point is %v, and should be root's alone", st.Mode().Perm())
	}
	if err := c.Unmount(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the point stayed after the unmount: %v", err)
	}
	if len(ran) != 2 || !strings.HasPrefix(ran[0], "mount -t zfs -o zfsutil zroot/ROOT/fw-1.1.0 ") || !strings.HasPrefix(ran[1], "umount ") {
		t.Errorf("%q", ran)
	}
}

// Destroying a snapshot releases the update hold first, then destroys; a file system gets no release.
// Hold puts the tag on, and a hold already there is no error.
func TestCmdDestroyReleasesTheUpdateHold(t *testing.T) {
	var ran []string
	c := &CmdZFS{Run: func(ctx context.Context, name string, args ...string) (string, error) {
		ran = append(ran, name+" "+strings.Join(args, " "))
		if len(args) > 0 && args[0] == "hold" {
			return "cannot hold snapshot 'x': tag already exists on this dataset", context.DeadlineExceeded
		}
		return "", nil
	}}
	if err := c.Destroy("zroot/data/config-a@update-b"); err != nil {
		t.Fatal(err)
	}
	if strings.Join(ran, ";") != "zfs release flintwall-update zroot/data/config-a@update-b;zfs destroy zroot/data/config-a@update-b" {
		t.Errorf("%q", ran)
	}
	ran = nil
	c.Destroy("zroot/data/config-b")
	if len(ran) != 1 || strings.Contains(ran[0], "release") {
		t.Errorf("a file system: %q", ran)
	}
	if err := c.Hold("zroot/data/config-a@update-b", HoldUpdate); err != nil {
		t.Errorf("a hold that is already there: %v", err)
	}
}

// Frees works out what removing a file system frees from its properties, because zfs destroy -nvp gives no
// figure for one (UPD-REST-5): its used when nothing is cloned from it; when a snapshot has a clone, the
// bytes written since the newest cloned snapshot and what each later snapshot holds alone. The numbers are
// those a pool of files on OpenZFS 2.4.4 gave (a 20 MB file, a snapshot, a clone, 7.4 MB written after).
func TestCmdFreesFromTheProperties(t *testing.T) {
	props := map[string]string{
		"zroot/ROOT/a used": "28499968", "zroot/ROOT/a written@image": "7413760",
		"zroot/ROOT/a@later used": "1000", "zroot/ROOT/solo used": "5000000",
	}
	snaps := map[string]string{"zroot/ROOT/a": "zroot/ROOT/a@image\nzroot/ROOT/a@later", "zroot/ROOT/solo": "zroot/ROOT/solo@image"}
	clones := map[string]string{"zroot/ROOT/a@image": "zroot/ROOT/b"}
	c := &CmdZFS{Run: func(ctx context.Context, name string, args ...string) (string, error) {
		a := strings.Join(args, " ")
		switch {
		case strings.HasPrefix(a, "list -H -o name -t snapshot"):
			return snaps[args[len(args)-1]] + "\n", nil
		case strings.HasPrefix(a, "get -H -o value clones "):
			if v, ok := clones[args[len(args)-1]]; ok {
				return v + "\n", nil
			}
			return "-\n", nil
		case strings.HasPrefix(a, "get -H -p -o value "):
			prop, ds := args[len(args)-2], args[len(args)-1]
			if v, ok := props[ds+" "+prop]; ok {
				return v + "\n", nil
			}
			return "", fmt.Errorf("no %s of %s", prop, ds)
		}
		return "", fmt.Errorf("unexpected %s %s", name, a)
	}}
	if n, err := c.Frees("zroot/ROOT/a"); err != nil || n != 7413760+1000 {
		t.Errorf("a file system whose snapshot has a clone: %d, %v (used says 28499968, mostly shared)", n, err)
	}
	if n, err := c.Frees("zroot/ROOT/solo"); err != nil || n != 5000000 {
		t.Errorf("a file system nothing is cloned from: %d, %v", n, err)
	}
	if _, err := c.Frees("zroot/ROOT/nothing"); err == nil {
		t.Error("a file system ZFS does not know gave no error")
	}
	props["zroot/ROOT/solo used"] = "lots"
	if _, err := c.Frees("zroot/ROOT/solo"); err == nil {
		t.Error("a used that is not a number gave no error")
	}
}

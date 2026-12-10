package repotest

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The image build's two shell scripts, run with sh against fixtures. They skip
// where there is no sh.

func buildSh(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	return sh
}

func script(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "image", "build", name))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.ToSlash(p)
}

// A root with modules a, b and c, and a fake chroot that answers modprobe --show-depends from what is
// on disk, printing paths as the image's modprobe does, or in another form when form is set.
func moduleRoot(t *testing.T, form string) (root, chroot string) {
	t.Helper()
	root = filepath.ToSlash(t.TempDir())
	for _, m := range []string{"a", "b", "c"} {
		p := filepath.Join(root, "lib/modules/6.1.0/kernel", m+".ko.gz")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("module "+m), 0o644)
	}
	// "chroot R /sbin/modprobe -S K --ignore-install --show-depends M" and "chroot R /sbin/depmod K"
	fake := `#!/bin/sh
r=$1; shift
case "$1" in
/sbin/depmod) exit 0 ;;
/sbin/modprobe)
	m=$6
	f="$r/lib/modules/$3/kernel/$m.ko.gz"
	[ -e "$f" ] || { echo "modprobe: FATAL: Module $m not found" >&2; exit 1; }
	echo "insmod ` + form + `/lib/modules/$3/kernel/$m.ko.gz"
	;;
esac
`
	chroot = filepath.ToSlash(filepath.Join(t.TempDir(), "chroot"))
	os.WriteFile(chroot, []byte(fake), 0o755)
	return root, chroot
}

func modules(t *testing.T, root string) string {
	t.Helper()
	var got []string
	filepath.Walk(filepath.Join(root, "lib/modules"), func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			got = append(got, strings.TrimSuffix(filepath.Base(p), ".ko.gz"))
		}
		return nil
	})
	return strings.Join(got, " ")
}

func prune(t *testing.T, root, chroot, allow string) (string, error) {
	t.Helper()
	cmd := exec.Command(buildSh(t), script(t, "prune-modules.sh"), root, "6.1.0", allow)
	cmd.Env = append(os.Environ(), "CHROOT="+chroot)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// The pruning removes what is not allowed, and removes nothing when the list it would keep
// can't be trusted. The control is the good run, where c goes and a and b stay.
func TestPruneModulesNeverRemovesEverything(t *testing.T) {
	allowFile := func(body string) string {
		p := filepath.ToSlash(filepath.Join(t.TempDir(), "modules.allow"))
		os.WriteFile(p, []byte(body), 0o644)
		return p
	}
	root, chroot := moduleRoot(t, "")
	if out, err := prune(t, root, chroot, allowFile("# comment\na\nb  # note\n")); err != nil || modules(t, root) != "a b" {
		t.Fatalf("control: the good run kept %q: %v\n%s", modules(t, root), err, out)
	}
	for name, c := range map[string]struct{ form, allow string }{
		"an allowlist that can't be read":           {"", "/nonexistent/modules.allow"},
		"an allowlist of comments only":             {"", ""},
		"paths in another form than the disk's":     {"/usr", "a\nb\n"},
		"an allowlist that names a module not there": {"", "a\nzzz\n"},
	} {
		root, chroot := moduleRoot(t, c.form)
		allow := c.allow
		if name == "an allowlist of comments only" {
			allow = allowFile("# nothing here\n# nor here\n")
		} else if allow == "a\nb\n" || allow == "a\nzzz\n" {
			allow = allowFile(allow)
		}
		out, err := prune(t, root, chroot, allow)
		if err == nil {
			t.Errorf("%s: the run passed\n%s", name, out)
		}
		if got := modules(t, root); got != "a b c" {
			t.Errorf("%s: modules left %q, want all three\n%s", name, got, out)
		}
	}
}

// A copy of Alpine's init with the import in the forms of v3.24 (quoted) and v3.23 (unquoted).
const initForms = `#!/bin/sh
setup() {
	local _root_pool="$KOPT_root"
	if [ -n "$force" ]; then
		zpool import -N -d /dev -f "$_root_pool"
	else
		zpool import -N -d /dev $_root_pool
	fi
	# zpool import is not run here
	zpool list -H "$_root_pool"
}
`

func patch(t *testing.T, body string) (string, string, error) {
	t.Helper()
	f := filepath.ToSlash(filepath.Join(t.TempDir(), "initramfs-init"))
	os.WriteFile(f, []byte(body), 0o644)
	out, err := exec.Command(buildSh(t), script(t, "patch-init.sh"), f).CombinedOutput()
	b, _ := os.ReadFile(f)
	return string(out), string(b), err
}

// Both known forms are patched; an import of a form it doesn't know stops the build even
// while a known one remains, as one left unpatched would import the pool by name.
func TestPatchInitAccountsForEveryImport(t *testing.T) {
	out, got, err := patch(t, initForms)
	if err != nil || strings.Count(got, `"${_fw_pool_id:-$_root_pool}"`) != 2 {
		t.Fatalf("control: the known forms: %v\n%s\n%s", err, out, got)
	}
	unknown := strings.Replace(initForms, `zpool list -H "$_root_pool"`, `zpool import -N -d /dev -o readonly=on "$_root_pool"`, 1)
	out, _, err = patch(t, unknown)
	if err == nil || !strings.Contains(out, "zpool import") {
		t.Errorf("an import in a form the patch doesn't know passed: %v\n%s", err, out)
	}
	// a comment that names the command is not an import (control)
	if _, _, err := patch(t, strings.Replace(initForms, "# zpool import is not run here", "# zpool import is not run here either", 1)); err != nil {
		t.Errorf("a comment was counted as an import: %v", err)
	}
}

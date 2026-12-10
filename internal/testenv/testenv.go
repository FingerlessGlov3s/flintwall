// Package testenv decides what a test does when the machine running it lacks something the test needs:
// root, a network namespace, a writable sysctl, a program, a fixture file, real hardware.
//
// Two modes. By default a missing requirement skips the test, with a reason in plain words, so the suite
// runs on a laptop or GitHub's hosted runner, where nothing privileged exists. With
// FLINTWALL_TEST_PRIVILEGED=1 the environment claims to have everything (root, namespaces, nftables, the
// image's packages): the lab and the VM job set it. There a missing requirement fails the test with the
// same reason, so nothing is skipped quietly and an image that lost a package shows red.
//
// A requirement of real hardware (a physical NIC, a ZFS pool, a particular device) skips in both modes:
// only Hardware says so, and a lab pass on the box itself runs those.
//
// Every Need function is called from the test, not from TestMain, so the reason is attached to the test
// that wanted it.
package testenv

import (
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// Env is the variable that turns missing requirements from skips into failures.
const Env = "FLINTWALL_TEST_PRIVILEGED"

// Strict reports whether a missing requirement fails the test instead of skipping it.
func Strict() bool { return os.Getenv(Env) == "1" }

// Missing ends the test because a requirement is missing: a failure in strict mode, else a skip.
// It is for a requirement the other Need functions don't cover; say in plain words what is missing.
func Missing(t testing.TB, format string, args ...any) {
	t.Helper()
	msg := fmt.Sprintf(format, args...)
	if Strict() {
		t.Fatalf("%s=1 says this machine has everything, but %s", Env, msg)
	}
	t.Skip(msg)
}

// Hardware skips the test whatever the mode, for a requirement of real hardware that no job here has.
// The reason names it, for example "a physical network card with a driver that reports link settings".
func Hardware(t testing.TB, what string) {
	t.Helper()
	t.Skipf("needs real hardware: %s", what)
}

// NeedRoot requires the effective user to be root. why says what the test does with it, in plain
// words, and is part of the skip message.
func NeedRoot(t testing.TB, why string) {
	t.Helper()
	if os.Geteuid() != 0 {
		Missing(t, "this test needs root (%s), and it runs as user %d", why, os.Geteuid())
	}
}

// NeedNotRoot skips the test when it runs as root, for a test of what a user without rights is refused. It
// skips in strict mode too: strict mode claims privileges, it never claims their absence, so a root lab
// run is expected to skip these.
func NeedNotRoot(t testing.TB, why string) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skipf("this test needs an unprivileged user (%s), and it runs as root", why)
	}
}

// NeedBinary requires a program on PATH, and returns its path.
func NeedBinary(t testing.TB, name string) string {
	t.Helper()
	p, err := exec.LookPath(name)
	if err != nil {
		Missing(t, "the program %q isn't installed here", name)
		return ""
	}
	return p
}

// NeedFixture requires a file the test reads, for a recording taken from a real machine that this
// checkout does not hold.
func NeedFixture(t testing.TB, path string) {
	t.Helper()
	if _, err := os.Stat(path); err != nil {
		Missing(t, "the fixture file %s is missing: %v", path, err)
	}
}

// NeedWritable requires a path (a sysctl file, a device node, a directory) to be open for writing by
// this process. It opens the path and closes it again without writing: for a directory it creates and
// removes a file in it.
func NeedWritable(t testing.TB, path string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		Missing(t, "%s doesn't exist here: %v", path, err)
		return
	}
	if fi.IsDir() {
		f, err := os.CreateTemp(path, ".testenv-")
		if err != nil {
			Missing(t, "the directory %s isn't writable by this user: %v", path, err)
			return
		}
		f.Close()
		os.Remove(f.Name())
		return
	}
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if err != nil {
		Missing(t, "%s isn't writable by this user: %v", path, err)
		return
	}
	f.Close()
}

// NeedChown requires the process to be able to give a file to another user, which takes root or the
// CAP_CHOWN capability. It tries it in a temporary directory.
func NeedChown(t testing.TB, why string) {
	t.Helper()
	if !CanChown() {
		Missing(t, "this test needs to give files to other users (%s), which this user can't", why)
	}
}

// CanChown reports whether this process can change a file's owner to another user.
func CanChown() bool {
	d, err := os.MkdirTemp("", "testenv-chown-")
	if err != nil {
		return false
	}
	defer os.RemoveAll(d)
	// Another uid than our own: giving a file to ourselves always works, and proves nothing.
	return os.Lchown(d, os.Getuid()+1, os.Getgid()) == nil
}

// Chown is os.Chown for a test's setup, where the owner is incidental: the test is of something else
// that happens to make a home or a data directory. With the right to chown it does so, as the
// production code does. Without it, it does nothing and returns nil, unless Strict, where the missing
// right is an error. A test that checks an owner must use NeedChown and the real call instead.
func Chown(path string, uid, gid int) error {
	if runtime.GOOS == "windows" {
		return nil // files there have no Unix owner
	}
	err := os.Chown(path, uid, gid)
	if err != nil && !Strict() && isPerm(err) {
		return nil
	}
	return err
}

// Lchown is Chown for a link's own owner.
func Lchown(path string, uid, gid int) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	err := os.Lchown(path, uid, gid)
	if err != nil && !Strict() && isPerm(err) {
		return nil
	}
	return err
}

func isPerm(err error) bool {
	return err != nil && (os.IsPermission(err) || strings.Contains(err.Error(), "operation not permitted"))
}

// NeedNetns requires the right to make a named network namespace with ip(8), which takes root (or
// CAP_SYS_ADMIN and CAP_NET_ADMIN) and a mount that allows it. It makes one and removes it.
func NeedNetns(t testing.TB, why string) {
	t.Helper()
	if err := NetnsError(); err != nil {
		Missing(t, "this test needs its own network namespace (%s), and `ip netns add` fails here: %v", why, err)
	}
}

var (
	netnsOnce sync.Once
	netnsErr  error
)

// NetnsError is nil where a named network namespace can be made, else why not. The answer is kept: it is
// one probe for the whole test binary.
func NetnsError() error {
	netnsOnce.Do(func() {
		if out, err := netnsProbe(); err != nil {
			netnsErr = fmt.Errorf("%w %s", err, out)
		}
	})
	return netnsErr
}

func netnsProbe() (string, error) {
	ip, err := exec.LookPath("ip")
	if err != nil {
		return "", fmt.Errorf("the ip program isn't installed")
	}
	name := fmt.Sprintf("fwprobe%d", os.Getpid())
	out, err := exec.Command(ip, "netns", "add", name).CombinedOutput()
	if err != nil {
		return strings.TrimSpace(string(out)), err
	}
	exec.Command(ip, "netns", "del", name).Run()
	return "", nil
}

// NeedUnshareNet requires the right to unshare the network namespace of a thread, which a test that
// forks into its own namespace uses instead of ip(8). It tries it on a thread of its own, which is
// then ended.
func NeedUnshareNet(t testing.TB, why string) {
	t.Helper()
	if err := unshareNetProbe(); err != nil {
		Missing(t, "this test needs to unshare its network namespace (%s), and that fails here: %v", why, err)
	}
}

// OwnerOr is the owner a test's setup should give a file: uid where this process can chown to it (or
// where Strict says the machine must), else -1, which leaves the file with its maker. For a seam that
// takes an owner rather than a chown function.
func OwnerOr(uid int) int {
	if Strict() || CanChown() {
		return uid
	}
	return -1
}

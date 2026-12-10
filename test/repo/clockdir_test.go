package repotest

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The image's /etc/localtime links to a file in /var/lib/flintwall, and fw-clock keeps its stamp there.
// The core must keep the zone link and its hourly stamp in the same directory: the lab found it
// writing them under /config, so the zone never reached any program and the stamp the next boot reads
// was only the one shutdown wrote. The paths in the build, the boot script and the init script agree.
func TestClockFilesAreWhereTheImageLooks(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(filepath.Join(root, p))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	build := read("image/build/build-rootfs.sh")
	m := regexp.MustCompile(`ln -sf (\S+)/localtime "\$R/etc/localtime"`).FindStringSubmatch(build)
	if m == nil {
		t.Fatal("the build no longer links /etc/localtime")
	}
	dir := m[1]
	init := read("image/overlay/etc/init.d/flintwalld")
	if !strings.Contains(init, "--clock-dir="+dir) {
		t.Errorf("flintwalld's init script does not pass --clock-dir=%s, where /etc/localtime points", dir)
	}
	clock := read("image/overlay/usr/libexec/flintwall/fw-clock")
	if !strings.Contains(clock, "STAMP=${FW_CLOCK_STAMP:-"+dir+"/clock-stamp}") {
		t.Errorf("fw-clock does not keep its stamp in %s", dir)
	}
	if !strings.Contains(read("cmd/flintwalld/main.go"), `filepath.Join(clockDir, "localtime")`) {
		t.Error("the core does not put the zone link in the clock directory")
	}
}

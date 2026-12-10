package espmount

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A-1701: an ESP mount names an iocharset other than utf8, the one the kernel warns about.
func TestOptionsNameACharsetTheKernelDoesNotWarnAbout(t *testing.T) {
	for _, own := range []string{"", "ro,nodev,nosuid,noexec", "rw"} {
		got := Options(own)
		if !strings.Contains(","+got+",", ",iocharset=iso8859-1,") {
			t.Errorf("Options(%q) = %q: no iocharset=iso8859-1", own, got)
		}
		if strings.Contains(got, "utf8") {
			t.Errorf("Options(%q) = %q names utf8", own, got)
		}
		if own != "" && !strings.HasPrefix(got, own+",") {
			t.Errorf("Options(%q) = %q: the caller's options aren't kept first", own, got)
		}
	}
}

// A-1701: every FAT mount the box's programs make goes through Options, so none is made with the
// kernel's default iocharset. Reads the sources: a mount of "vfat", or of a type that may be vfat,
// whose line doesn't call Options fails, naming it.
func TestEveryFATMountUsesOptions(t *testing.T) {
	if _, err := os.Stat("../../image/fwplatform"); err != nil {
		t.Skip("the source tree isn't here (a test binary copied to a lab VM): this test reads the sources")
	}
	var seen int
	for _, dir := range []string{"../../image/fwplatform", "../update", "../recon", "../../cmd"} {
		err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for i, line := range strings.Split(string(b), "\n") {
				if !strings.Contains(line, `"mount"`) || !strings.Contains(line, `"-t"`) {
					continue
				}
				if strings.Contains(line, `"zfs"`) || strings.Contains(line, `"-t", "zfs"`) {
					continue
				}
				seen++
				viaOpts := strings.Contains(line, "opts") && strings.Contains(string(b), "opts = espmount.Options(opts)")
				if !strings.Contains(line, "espmount.Options(") && !viaOpts {
					t.Errorf("%s:%d mounts a filesystem that may be FAT without espmount.Options: %s", p, i+1, strings.TrimSpace(line))
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	// Positive control: the scan found the mounts it is about (fw-platform's and the USB scanner's).
	if seen < 6 {
		t.Errorf("found %d FAT mounts, expected at least 6: the scan is reading the wrong files", seen)
	}
}

package box

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/update/efi"
)

// The boot's on_trial reads BootCurrent with the shell, and has to agree with ReadBootVar and
// efibootmgr. The fixtures are the bytes efivarfs gives: 4 bytes of attributes, then the number,
// little-endian. Round 5 in the lab read the attributes as the number (06 00 for 000D).
func TestBootCurrentInTheBootsShell(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh here")
	}
	src, err := os.ReadFile("../../../image/overlay/usr/libexec/flintwall/common")
	if err != nil {
		t.Fatal(err)
	}
	s := string(src)
	i := strings.Index(s, "boot_current() {")
	j := strings.Index(s[i:], "\n}\n")
	fn := s[i : i+j+3]
	d := t.TempDir()
	for _, c := range []struct {
		bytes []byte
		want  string
	}{
		{[]byte{0x06, 0, 0, 0, 0x0d, 0}, "000D"},
		{[]byte{0x07, 0, 0, 0, 0x0a, 0x01}, "010A"},
		{[]byte{0x06, 0, 0, 0, 0, 0}, "0000"},
	} {
		f := filepath.Join(d, "BootCurrent-"+efi.GlobalGUID)
		if err := os.WriteFile(f, c.bytes, 0o644); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command(sh, "-c", fn+"\nboot_current \"$1\"", "sh", filepath.ToSlash(f)).Output()
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.TrimSpace(string(out)); got != c.want {
			t.Errorf("% x: got %q, want %q", c.bytes, got, c.want)
		}
		// Go's reader agrees.
		if got, err := efi.ReadBootVar(d, "BootCurrent"); err != nil || got != c.want {
			t.Errorf("ReadBootVar: %q %v", got, err)
		}
	}
	// A short file says nothing, rather than a wrong number.
	f := filepath.Join(d, "short")
	_ = os.WriteFile(f, []byte{6, 0, 0, 0}, 0o644)
	out, _ := exec.Command(sh, "-c", fn+"\nboot_current \"$1\"", "sh", filepath.ToSlash(f)).Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Errorf("a short file read as %q", out)
	}
}

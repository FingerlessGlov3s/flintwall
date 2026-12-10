package dns

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The forwarder's log is read by its end, whatever its size.
func TestForwarderLogIsReadByItsTail(t *testing.T) {
	p := filepath.Join(t.TempDir(), "doh.log")
	body := strings.Repeat("old line of the log\n", 200000) + "the last thing logged\n"
	os.WriteFile(p, []byte(body), 0o644)
	got := readFile(p)
	if len(got) > 16<<10 || lastLine(got) != "the last thing logged" {
		t.Errorf("read %d bytes, last line %q", len(got), lastLine(got))
	}
	if readFile(filepath.Join(t.TempDir(), "none")) != "" { // the control: a missing file is empty
		t.Error("a missing log read as text")
	}
}

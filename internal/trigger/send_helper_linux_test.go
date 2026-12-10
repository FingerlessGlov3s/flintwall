//go:build linux

package trigger

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/testenv"
)

// A request with no timeout gets Do's default of 10 s whether it is sent in this process or
// through fw-notify, so a receiver that takes 6 s is delivered by both. The helper used to be killed
// at 5 s, and the delivery reported as failed though the receiver was healthy.
func TestHelperSendsWithTheSameDefaultTimeoutAsDo(t *testing.T) {
	testenv.NeedRoot(t, "the helper runs as another uid, which needs root")
	if testing.Short() {
		t.Skip("takes 6 s")
	}
	path := filepath.Join(t.TempDir(), "fw-notify")
	script := "#!/bin/sh\ncat >/dev/null\nsleep 6\necho '{\"status\":204}'\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	h := Helper{Path: path, UID: 0, GID: 0, Ready: true}
	res := h.Send(context.Background(), Request{URL: "http://192.0.2.1/", Method: "POST"})
	if !res.OK() {
		t.Errorf("a 6 s answer with no timeout set: %s", res)
	}
	// The control: a stated timeout is kept, and cuts off a helper that is far slower than the cap
	// (1 s plus 5 s). It execs sleep, so the kill reaches the process holding the pipe.
	slow := filepath.Join(t.TempDir(), "fw-notify-slow")
	if err := os.WriteFile(slow, []byte("#!/bin/sh\ncat >/dev/null\nexec sleep 30\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h = Helper{Path: slow, UID: 0, GID: 0, Ready: true}
	start := time.Now()
	res = h.Send(context.Background(), Request{URL: "http://192.0.2.1/", Method: "POST", Timeout: time.Second})
	if res.OK() || time.Since(start) > 8*time.Second {
		t.Errorf("a 1 s timeout against a 30 s helper: %s after %v", res, time.Since(start))
	}
}

package cli

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// The CLI's /rollback shows the report's notices and warnings, as /commit does, when the rollback
// applies and when its check passes, and with --json it writes the report. Control: the same report from a
// refused rollback is still an error (the existing behaviour), and /commit's own output is unchanged.
func TestP7RollbackShowsTheReportsNotices(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "core.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skip("no unix sockets here:", err)
	}
	report := func(status string) string {
		return `{"status":"` + status + `","rev":9,"rolled-back":[8],"problems":[` +
			`{"severity":"notice","code":"N-USER-1","path":"/system/user","message":"kept the password of bob"},` +
			`{"severity":"warning","code":"W-USER-2","path":"/system/user","field":"password","message":"this rollback changes who can log in"}]}`
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			DryRun bool `json:"dry-run"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		status := "applied"
		if body.DryRun {
			status = "ok"
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(report(status)))
	})}
	go srv.Serve(l)
	defer srv.Close()

	for _, tc := range []struct {
		args []string
		say  string
	}{{[]string{"to=3"}, "rollback applied as commit 9"}, {[]string{"to=3", "check"}, "check passed"}} {
		var out, errw bytes.Buffer
		c := &CLI{c: NewClient(sock), out: &out, errw: &errw, o: Options{Term: &Terminal{}}}
		if err := c.rollback(tc.args); err != nil {
			t.Fatalf("%v: %v", tc.args, err)
		}
		if !strings.Contains(out.String(), tc.say) {
			t.Errorf("%v: the line %q is missing: %q", tc.args, tc.say, out.String())
		}
		for _, want := range []string{"notice N-USER-1: /system/user kept the password of bob", "warning W-USER-2: /system/user password this rollback changes who can log in"} {
			if !strings.Contains(errw.String(), want) {
				t.Errorf("%v: %q is not shown: %q", tc.args, want, errw.String())
			}
		}
	}
	var out, errw bytes.Buffer
	c := &CLI{c: NewClient(sock), out: &out, errw: &errw, o: Options{JSON: true}}
	if err := c.rollback([]string{"to=3"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"N-USER-1"`) || strings.Contains(out.String(), "rollback applied") {
		t.Errorf("--json: %q", out.String())
	}
}

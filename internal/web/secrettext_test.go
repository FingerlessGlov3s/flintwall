package web

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// A secret-text action argument reaches the core and is in no web log line, whatever the request log
// is set to: the log names the method, path, status and source, not a body or a query, even one a client wrongly put the secret in. Both address
// families. The control is that the log does hold the request (path and status), so an empty log
// cannot pass for a clean one.
func TestWebLogNeverHoldsASecretTextArgument(t *testing.T) {
	var buf bytes.Buffer
	s, fc := testServer(t, func(set *Settings) { set.APIEnabled = true; set.RequestLog = "all" })
	s.Log = slog.New(slog.NewTextHandler(&buf, nil))
	h := s.HTTPS()
	const secret = "correct-horse-9f3a"
	for _, src := range []string{v4src, "[2001:db8:2::1]:5"} {
		rec := do(h, "POST", "/rest/system/user/alice/action/set-password?password="+secret, "fw.example.net", src,
			map[string]string{"Authorization": "Bearer goodtoken", "Content-Type": "application/json"}, `{"password":"`+secret+`"}`)
		if rec.Code != 200 {
			t.Fatalf("%s: %d", src, rec.Code)
		}
	}
	if len(fc.seen) != 2 {
		t.Fatalf("the core saw %d requests, want 2", len(fc.seen))
	}
	log := buf.String()
	if strings.Contains(log, secret) {
		t.Errorf("a secret is in the web log:\n%s", log)
	}
	if !strings.Contains(log, "/rest/system/user/alice/action/set-password") || !strings.Contains(log, "status=200") {
		t.Errorf("the log does not hold the request, so the check proves nothing:\n%s", log)
	}
}

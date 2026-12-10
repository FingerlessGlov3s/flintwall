//go:build mcpconform

package mcp_test

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/testbox"
)

// TestConformanceOracle runs the dev-only oracle in test/mcpconform, a separate Go module that drives
// this stack with the official SDK's client. It is built only with the mcpconform tag, so it never runs
// in the normal suite:
//
//	go test -tags mcpconform -run TestConformanceOracle ./internal/mcp/
//
// The front handler stands in for flintwall-web: it turns the Authorization header into the
// internal headers the core reads, and nothing a client sends in those headers gets through.
func TestConformanceOracle(t *testing.T) {
	x := newBox(t)
	c0 := x.Candidate(x.root)
	x.Add(x.root, c0, "/test/link", testbox.F{"name": "lan0", "mtu": testbox.Num(1400)})
	x.MustApply(x.root, c0)

	front := http.NewServeMux()
	front.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		for k := range r.Header {
			if strings.HasPrefix(strings.ToLower(k), "x-flintwall-") {
				r.Header.Del(k)
			}
		}
		if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
			r.Header.Set(api.HeaderWebBearer, strings.TrimSpace(h[len("Bearer "):]))
		}
		r.Header.Set(api.HeaderWebSource, "192.0.2.10")
		x.web.ServeHTTP(w, r)
	})
	srv := httptest.NewServer(front)
	defer srv.Close()

	cmd := exec.Command("go", "-C", "../../test/mcpconform", "test", "./...", "-count=1", "-v")
	cmd.Env = append(os.Environ(),
		"MCPCONFORM_URL="+srv.URL+"/mcp",
		"MCPCONFORM_TOKEN="+x.token["all"],
		"MCPCONFORM_TOKEN_RO="+x.token["ro"])
	out, err := cmd.CombinedOutput()
	t.Logf("%s", out)
	if err != nil {
		t.Fatalf("oracle failed: %v", err)
	}
}

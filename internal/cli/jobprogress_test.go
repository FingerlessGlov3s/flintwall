package cli

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/termsafe"
)

// watchServer answers /rest/job/x/watch with progress lines and then the finished job.
func watchServer(t *testing.T, lines ...string) *Client {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, l := range lines {
			fmt.Fprintln(w, l)
		}
	}))
	t.Cleanup(ts.Close)
	return &Client{HTTP: &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return net.Dial("tcp", strings.TrimPrefix(ts.URL, "http://"))
	}}}}
}

// A job's progress at a terminal is written over the one line with the terminal's own sequences, not
// through the writer that shows control characters: no "\x0d" or "\x1b" as text, and the line is cleared at the
// end. Not at a terminal, each progress line is its own line on stderr. The first CLI test to start a job.
func TestJobProgressIsDrawnOnOneLineNotShownAsEscapes(t *testing.T) {
	progress := func(done int) string {
		return fmt.Sprintf(`{"progress":{"done":%d,"total":100,"unit":"MiB"}}`, done)
	}
	lines := []string{progress(12), progress(13), `{"text":"copied"}`, `{"job":{"id":"x","state":"done","action":"backup"}}`}

	term, tout := fakeTerminal("")
	term.keys = make(chan rune) // a terminal that stays open
	var out strings.Builder
	c := &CLI{c: watchServer(t, lines...), o: Options{Term: term}, out: termsafe.Writer{W: &out}, errw: termsafe.Writer{W: &out}}
	if err := c.watchJob("x", false, nil); err != nil {
		t.Fatal(err)
	}
	raw := tout.String()
	for _, want := range []string{"\r\x1b[K12 of 100 MiB", "\r\x1b[K13 of 100 MiB"} {
		if !strings.Contains(raw, want) {
			t.Errorf("the terminal was not given %q: %q", want, raw)
		}
	}
	if !strings.HasSuffix(raw, "\r\x1b[K") {
		t.Errorf("the progress line was not cleared at the end: %q", raw)
	}
	for _, shown := range []string{`\x0d`, `\x1b`, `\r`} {
		if strings.Contains(raw+out.String(), shown) {
			t.Errorf("a control character is shown as text %q: %q %q", shown, raw, out.String())
		}
	}
	if !strings.Contains(out.String(), "copied") {
		t.Errorf("the job's own line is missing: %q", out.String())
	}

	// Not at a terminal: one line each on stderr, and nothing drawn.
	var errs, outs strings.Builder
	c = &CLI{c: watchServer(t, lines...), o: Options{}, out: termsafe.Writer{W: &outs}, errw: termsafe.Writer{W: &errs}}
	if err := c.watchJob("x", false, nil); err != nil {
		t.Fatal(err)
	}
	if strings.Count(errs.String(), "\n") != 2 || strings.Contains(errs.String()+outs.String(), "\x1b") {
		t.Errorf("no terminal: stderr %q, stdout %q", errs.String(), outs.String())
	}
}

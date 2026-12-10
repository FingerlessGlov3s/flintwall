package api_test

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/api"
	"flintwall.org/flintwall/internal/recon"
)

// A run its caller named is stopped by that caller's interrupt as Ctrl-C stops it over the relay: it sends what
// it has, its summary and a stopped result, on its own stream (A-4911). The deny cases: another session's
// interrupt of the same name finds nothing and the run goes on, and a name that is not one, or is in use, is
// refused before the run starts. The control for each deny is the owner's own interrupt, which works.
func TestStreamNamedRunInterruptedByItsCaller(t *testing.T) {
	s := newStreamBox(t)
	const name = "g2a-run-0123456789abcdef"
	a := s.Session("alice")
	res := s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 0}, map[string]string{"X-Test-Session": a.Session, api.HeaderRun: name})
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	if l := readLine(t, br); l.Text == nil || *l.Text != "line 1" {
		t.Fatalf("%+v", l)
	}

	// Deny: the same name in use by this session is refused, and the run it names goes on.
	dup := s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 0}, map[string]string{"X-Test-Session": a.Session, api.HeaderRun: name})
	body, _ := io.ReadAll(dup.Body)
	dup.Body.Close()
	if dup.StatusCode != 400 || !strings.Contains(string(body), "E-STREAM-3") {
		t.Errorf("a name in use: %d %s", dup.StatusCode, body)
	}
	// Deny: a name that isn't one.
	bad := s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 0}, map[string]string{"X-Test-Session": a.Session, api.HeaderRun: "short"})
	body, _ = io.ReadAll(bad.Body)
	bad.Body.Close()
	if bad.StatusCode != 400 || !strings.Contains(string(body), "E-STREAM-3") {
		t.Errorf("a name too short: %d %s", bad.StatusCode, body)
	}
	// Deny: another session, and no session, cannot interrupt it.
	b := s.Session("alice")
	for _, h := range []map[string]string{{"X-Test-Session": b.Session}, nil} {
		other := s.post(t, "/rest/stream/"+name+"/interrupt", map[string]any{}, h)
		body, _ = io.ReadAll(other.Body)
		other.Body.Close()
		if other.StatusCode != 404 || !strings.Contains(string(body), "E-STREAM-2") {
			t.Errorf("another caller's interrupt %v: %d %s", h, other.StatusCode, body)
		}
	}
	s.stillRunning(t, "after interrupts that weren't its caller's")

	// The control: its own caller's interrupt stops it, and the stream ends with the summary and a stopped result.
	own := s.post(t, "/rest/stream/"+name+"/interrupt", map[string]any{}, map[string]string{"X-Test-Session": a.Session})
	body, _ = io.ReadAll(own.Body)
	own.Body.Close()
	if own.StatusCode != 200 || !strings.Contains(string(body), "interrupted") {
		t.Fatalf("the caller's own interrupt: %d %s", own.StatusCode, body)
	}
	var texts []string
	var result map[string]any
	for i := 0; result == nil; i++ {
		if i > 200 {
			t.Fatalf("no result after the interrupt: %v", texts)
		}
		l := readLine(t, br)
		if l.Text != nil {
			texts = append(texts, *l.Text)
		}
		result = l.Result
	}
	if len(texts) == 0 || !strings.HasPrefix(texts[len(texts)-1], "summary: ") || result["stopped"] != true {
		t.Errorf("the interrupt should end with the summary and a stopped result: %v %v", texts, result)
	}
	if cause := s.ended(t, 2*time.Second); !errors.Is(cause, recon.ErrStopped) {
		t.Errorf("an interrupt is a stop: %v", cause)
	}
	// Ended, its name is forgotten: an interrupt now finds nothing, and the name can be used again.
	// The name is let go a moment after the result is sent, so it is asked for until it answers, within a bound.
	lateCode := 0
	for i := 0; i < 100; i++ {
		late := s.post(t, "/rest/stream/"+name+"/interrupt", map[string]any{}, map[string]string{"X-Test-Session": a.Session})
		late.Body.Close()
		if lateCode = late.StatusCode; lateCode == 404 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if lateCode != 404 {
		t.Errorf("an interrupt after the end: %d", lateCode)
	}
	again := s.post(t, pingRun+"?stream=1", map[string]any{"address": "192.0.2.1", "count": 2}, map[string]string{"X-Test-Session": a.Session, api.HeaderRun: name})
	defer again.Body.Close()
	if again.StatusCode != 200 {
		t.Errorf("the name again, after its run ended: %d", again.StatusCode)
	}
}

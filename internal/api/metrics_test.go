package api_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/metrics"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/testbox"
)

func historyObject(path string) *schema.Object {
	return &schema.Object{Path: path, Title: "History test", Help: "An interface type for the history's tests.", Kind: schema.Collection, Key: "name",
		Fields: []schema.Field{{Name: "name", Type: schema.Label, Required: true, Impact: schema.Recreate, Group: "General", Help: "Name."}}}
}

// A-4321: /rest/metrics/traffic answers one interface's history for a row of the type named, as columns with gaps
// as null, saying where it is kept. Refused: a type that is not an interface's, a type the user can't read (the
// control is the same request from a user who can), a name that is not a row of that type (the control is one that
// is), and a range not kept.
func TestMetricsTrafficRoute(t *testing.T) {
	hist := metrics.Open("", nil)
	all := &schema.Object{Path: "/interface", Title: "Interfaces", Help: "Every interface.", Kind: schema.Collection, View: true}
	b := newBoxWith(t, testbox.With{Objects: []*schema.Object{all, historyObject("/interface/hist-a"), historyObject("/interface/hist-b")}},
		func(o *commit.Options) { o.TrafficHistory = hist })
	for _, p := range []string{"/interface/hist-a", "/interface/hist-b"} {
		c := b.candidate("alice")
		name := map[string]string{"/interface/hist-a": "wan0", "/interface/hist-b": "tun6"}[p]
		if r := b.call("POST", "/rest"+p, map[string]any{"name": name}, hdr{"X-Test-User": "alice", "X-Flintwall-Candidate": c}); r.status != http.StatusCreated && r.status != http.StatusOK {
			t.Fatalf("add %s: %d %s", p, r.status, r.body)
		}
		if r := b.call("POST", "/rest/commit", map[string]any{}, hdr{"X-Test-User": "alice", "X-Flintwall-Candidate": c}); r.status != http.StatusOK {
			t.Fatalf("commit %s: %d %s", p, r.status, r.body)
		}
	}
	now := time.Now()
	for i := 0; i < 3; i++ {
		hist.Add("wan0", now.Add(time.Duration(i-2)*time.Second), 8000, 16000)
	}
	r := b.call("GET", "/rest/metrics/traffic?path=/interface/hist-a&name=wan0&range=1h", nil, nil)
	if r.status != http.StatusOK {
		t.Fatalf("%d %s", r.status, r.body)
	}
	m := r.json(t)
	cols := m["columns"].(map[string]any)
	rx, tx := cols["rx"].([]any), cols["tx"].([]any)
	if m["kept"] != "memory" || !strings.Contains(m["note"].(string), "memory only") || m["unit"] != "bit/s" || len(rx) != 60 || cols["resolution"].(float64) != 60 {
		t.Fatalf("answer %v", m)
	}
	// The newest interval holds the samples just added (possibly split across a minute's edge: either is 8000).
	got := 0
	for i := range rx {
		if rx[i] != nil {
			if rx[i].(float64) != 8000 || tx[i].(float64) != 16000 {
				t.Fatalf("interval %d: %v %v", i, rx[i], tx[i])
			}
			got++
		} else if tx[i] != nil {
			t.Fatalf("interval %d: rx is a gap and tx is not", i)
		}
	}
	if got < 1 || got > 2 {
		t.Fatalf("%d intervals have data, want 1 or 2", got)
	}
	// A row with nothing recorded yet is an answer, with a note, not a refusal.
	if r := b.call("GET", "/rest/metrics/traffic?path=/interface/hist-b&name=tun6&range=30d", nil, nil); r.status != 200 || !strings.Contains(r.json(t)["note"].(string), "nothing has been recorded for tun6") {
		t.Fatalf("an empty series: %d %s", r.status, r.body)
	}
	for _, c := range []struct {
		url, code string
		status    int
		h         hdr
	}{
		{"/rest/metrics/traffic?path=/test/link&name=wan0&range=1h", "E-METRICS-1", 404, nil},
		{"/rest/metrics/traffic?path=/interface/hist-a&name=wan0&range=1h", "E-METRICS-2", 403, hdr{"X-Test-Deny-Path": "/interface/hist-a"}},
		{"/rest/metrics/traffic?path=/interface/hist-b&name=wan0&range=1h", "E-METRICS-3", 404, nil}, // wan0 is hist-a's
		{"/rest/metrics/traffic?path=/interface/hist-a&name=wan0&range=5m", "E-METRICS-4", 400, nil},
		{"/rest/metrics/other", "E-METRICS-4", 404, nil},
	} {
		r := b.call("GET", c.url, nil, c.h)
		if r.status != c.status || !strings.Contains(string(r.body), c.code) {
			t.Errorf("%s: %d %s, want %d %s", c.url, r.status, r.body, c.status, c.code)
		}
	}
	// The control of the read check: a user who may read hist-a but not hist-b reads hist-a.
	if r := b.call("GET", "/rest/metrics/traffic?path=/interface/hist-a&name=wan0&range=1h", nil, hdr{"X-Test-Deny-Path": "/interface/hist-b"}); r.status != 200 {
		t.Fatalf("control: %d %s", r.status, r.body)
	}
	// /interface, every interface's view, reads a name no row has (a PPP session's link), for who may read it; not for
	// who may not.
	if r := b.call("GET", "/rest/metrics/traffic?path=/interface&name=ppp0&range=24h", nil, nil); r.status != 200 {
		t.Fatalf("/interface: %d %s", r.status, r.body)
	}
	if r := b.call("GET", "/rest/metrics/traffic?path=/interface&name=ppp0&range=24h", nil, hdr{"X-Test-Deny-Path": "/interface"}); r.status != 403 {
		t.Fatalf("/interface refused: %d %s", r.status, r.body)
	}
	if r := b.call("POST", "/rest/metrics/traffic?path=/interface/hist-a&name=wan0&range=1h", map[string]any{}, nil); r.status != http.StatusMethodNotAllowed {
		t.Fatalf("POST: %d", r.status)
	}
}

// Without a store the route says so, rather than answer an empty history.
func TestMetricsTrafficWithoutAStore(t *testing.T) {
	b := newBox(t)
	if r := b.call("GET", "/rest/metrics/traffic?path=/interface/x&name=x&range=1h", nil, nil); r.status != http.StatusServiceUnavailable || !strings.Contains(string(r.body), "keeps no traffic history") {
		t.Fatalf("%d %s", r.status, r.body)
	}
}

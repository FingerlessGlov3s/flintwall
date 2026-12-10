package apisock

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/testbox"
	tr "flintwall.org/flintwall/internal/trigger"
)

const notifier = `{"name":"nt","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/nt"}],
"capabilities":{"notify":%s},
"objects":[{"path":"tunnel","kind":"collection","key":"name","title":"Tunnels","help":"Tunnels.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"notify-url","type":"string","max-len":512,"help":"Where to tell."},
           {"name":"note","type":"string","max-len":512,"help":"Not a URL."}]}]}`

type queue struct {
	got     []tr.Delivery
	pending int
}

func (q *queue) Enqueue(d tr.Delivery) error { q.got = append(q.got, d); q.pending++; return nil }
func (q *queue) Pending(string) int          { return q.pending }

func notifySetup(t *testing.T, capability string) (func(body string) (int, string), *queue, *commit.Engine) {
	t.Helper()
	cl, _, b, s, _ := setupWith(t, strings.Replace(notifier, "%s", capability, 1), 3000, func(b *testbox.Box, a commit.Actor, c string) {
		b.Add(a, c, "/addon/nt/tunnel", map[string]any{"name": "t1", "notify-url": "https://hooks.example.net/port", "note": "hello"})
	})
	q := &queue{}
	s.Webhooks = q
	s.Now = func() time.Time { return time.Date(2026, 11, 7, 12, 0, 0, 0, time.UTC) }
	return func(body string) (int, string) { return do(t, cl, "POST", "/addon/notify", body) }, q, b.Engine
}

// An addon's notify goes to the URL its operator set in its own row, never one it names: the
// delivery's URL is the row's, the body is the core's, and a field that isn't a URL, a row that
// isn't there, another addon's object or a manifest without notify are refused, each beside the
// control that's queued (A-717).
func TestNotifyGoesWhereTheOperatorSaid(t *testing.T) {
	post, q, e := notifySetup(t, "true")
	code, out := post(`{"path":"/addon/nt/tunnel","row":"t1","field":"notify-url","event":"port-changed","data":{"port":"40000","url":"https://elsewhere.example.org/"}}`)
	if code != 202 || len(q.got) != 1 {
		t.Fatalf("the control: %d %s", code, out)
	}
	d := q.got[0]
	if d.URL != "https://hooks.example.net/port" || d.Trigger != "addon:nt" || d.Method != "POST" {
		t.Fatalf("delivery %+v", d)
	}
	var body NotifyBody
	if err := json.Unmarshal([]byte(d.Body), &body); err != nil || body.Addon != "nt" || body.Row != "t1" || body.Event != "port-changed" || body.Data["port"] != "40000" {
		t.Fatalf("body %s: %v", d.Body, err)
	}
	for _, bad := range []string{
		`{"path":"/addon/nt/tunnel","row":"t1","field":"note","event":"x"}`,
		`{"path":"/addon/nt/tunnel","row":"t9","field":"notify-url","event":"x"}`,
		`{"path":"/addon/vpn/tunnel","row":"t1","field":"notify-url","event":"x"}`,
		`{"path":"/addon/nt/tunnel","row":"t1","field":"notify-url"}`,
		`{"path":"/addon/nt/tunnel","row":"t1","field":"notify-url","event":"x","data":{"big":"` + strings.Repeat("a", 5000) + `"}}`,
	} {
		if code, out := post(bad); code < 400 {
			t.Errorf("%s: %d %s", bad, code, out)
		}
	}
	if len(q.got) != 1 {
		t.Fatalf("%d queued", len(q.got))
	}
	// Another addon can't send to this one's URL; the control is its own.
	if _, _, err := e.AddonNotifyURL("addon:other", "/addon/nt/tunnel", "t1", "notify-url"); err == nil {
		t.Error("another addon used nt's notify-url")
	}
	if u, _, err := e.AddonNotifyURL("addon:nt", "/addon/nt/tunnel", "t1", "notify-url"); err != nil || u != "https://hooks.example.net/port" {
		t.Errorf("its own: %q %v", u, err)
	}
	// Too many waiting.
	q.pending = notifyMaxPending
	if code, _ := post(`{"path":"/addon/nt/tunnel","row":"t1","field":"notify-url","event":"x"}`); code != 429 {
		t.Errorf("past the limit: %d", code)
	}

	post, q, _ = notifySetup(t, "false")
	if code, _ := post(`{"path":"/addon/nt/tunnel","row":"t1","field":"notify-url","event":"x"}`); code != 403 || len(q.got) != 0 {
		t.Errorf("no notify in the manifest: %d", code)
	}
}

// Notify spends from the bucket the addon's other calls on the core's work do: after enough of
// them, a read of the core is refused 429 too, which it is not when notify spends nothing from it. The
// control is the read before the notifies, served.
func TestNotifySpendsFromTheCallRate(t *testing.T) {
	cl, _, _, s, _ := setupWith(t, strings.Replace(notifier, "%s", "true", 1), 3000, func(b *testbox.Box, a commit.Actor, c string) {
		b.Add(a, c, "/addon/nt/tunnel", map[string]any{"name": "t1", "notify-url": "https://hooks.example.net/port", "note": "hello"})
	})
	s.Webhooks = &queue{}
	read := func() int {
		code, _ := do(t, cl, "GET", "/rest/managed", "")
		return code
	}
	if code := read(); code == 429 {
		t.Fatalf("control: the read before any notify: %d", code)
	}
	body := `{"path":"/addon/nt/tunnel","row":"t1","field":"notify-url","event":"x"}`
	for i := 0; i < 900; i++ {
		do(t, cl, "POST", "/addon/notify", body)
	}
	if code := read(); code != 429 {
		t.Errorf("a read after 900 notifies: %d, want 429 (notify spent nothing from the call rate)", code)
	}
}

package apisock

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"flintwall.org/flintwall/internal/addon/manifest"
	"flintwall.org/flintwall/internal/commit"
	"flintwall.org/flintwall/internal/schema"
	"flintwall.org/flintwall/internal/schema/firewall"
	"flintwall.org/flintwall/internal/schema/system"
	"flintwall.org/flintwall/internal/testbox"
)

// pmMan is an addon that publishes port map entries into the map its row grants, named NAME so two
// of them can share a box.
const pmMan = `{"name":"NAME","version":"1.0.0","api-version":1,"publisher":"flintwall","description":"Test",
"processes":[{"name":"main","binary":"bin/x86_64/NAME"}],
"capabilities":{"publish":["/firewall/port-map/entry"]},
"objects":[{"path":"map","kind":"collection","key":"name","title":"Maps","help":"Maps it fills.",
 "fields":[{"name":"name","type":"label","required":true,"help":"Name."},
           {"name":"port-map","type":"ref","ref":"/firewall/port-map","required":true,"help":"The map."}],
 "grants":[{"from":"port-map","publish":"/firewall/port-map/entry","scope":"map"}]}]}`

func idsOf(t *testing.T, body string) []string {
	t.Helper()
	var out struct {
		IDs []string `json:"ids"`
	}
	if err := json.Unmarshal([]byte(body), &out); err != nil || out.IDs == nil {
		t.Fatalf("not an ids list: %q %v", body, err)
	}
	return out.IDs
}

// A-2490: an addon lists the entries it has published under a path, and only its own. Two addons
// each publish into their own map, in both families; each one's list holds its own ids (the control)
// and none of the other's, whichever way it spells the path, and a path nobody published under is an
// empty list that says nothing of what others hold.
func TestPublishedListsOnlyTheCallersRows(t *testing.T) {
	m2, err := manifest.Parse([]byte(strings.ReplaceAll(pmMan, "NAME", "pm2")))
	if err != nil {
		t.Fatal(err)
	}
	objs2, _ := m2.SchemaObjects()
	cl1, _, b, s, _ := setupBox(t, strings.ReplaceAll(pmMan, "NAME", "pm1"), 3000,
		testbox.With{Objects: append([]*schema.Object{&firewall.PortMap, &firewall.PortMapEntry}, objs2...)},
		func(b *testbox.Box, a commit.Actor, c string) {
			b.Add(a, c, firewall.PortMapPath, map[string]any{"name": "one"})
			b.Add(a, c, firewall.PortMapPath, map[string]any{"name": "two"})
			b.Add(a, c, system.AddonPath, map[string]any{"name": "pm2", "disabled": false})
			b.Add(a, c, "/addon/pm1/map", map[string]any{"name": "m", "port-map": "one"})
			b.Add(a, c, "/addon/pm2/map", map[string]any{"name": "m", "port-map": "two"})
		})
	p2, err := s.Socket("pm2", 3000, m2)
	if err != nil {
		t.Skipf("no unix sockets here: %v", err)
	}
	t.Cleanup(func() { s.Close("pm2") })
	cl2 := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Clean(p2))
	}}}
	_ = b

	publish := func(cl *http.Client, mp, proto, port, to string) string {
		t.Helper()
		code, body := do(t, cl, http.MethodPost, "/rest/managed/firewall/port-map/entry",
			`{"map":"`+mp+`","protocol":"`+proto+`","external-port":`+port+`,"to-address":"`+to+`"}`)
		if code != http.StatusOK {
			t.Fatalf("publish %s %s %s: %d %s", mp, proto, to, code, body)
		}
		var raw map[string]any
		json.Unmarshal([]byte(body), &raw)
		id, _ := raw["id"].(string)
		if id == "" {
			t.Fatalf("no id: %s", body)
		}
		return id
	}
	a4 := publish(cl1, "one", "tcp", "5000", "192.0.2.10")
	a6 := publish(cl1, "one", "udp", "5001", "2001:db8::10")
	b4 := publish(cl2, "two", "tcp", "6000", "192.0.2.20")
	b6 := publish(cl2, "two", "tcp", "6001", "2001:db8::20")

	list := func(cl *http.Client, path string) []string {
		t.Helper()
		code, body := do(t, cl, http.MethodGet, "/addon/published?path="+path, "")
		if code != http.StatusOK {
			t.Fatalf("published %s: %d %s", path, code, body)
		}
		return idsOf(t, body)
	}
	const entry = "/firewall/port-map/entry"
	for _, spelling := range []string{entry, "%2Ffirewall%2Fport-map%2Fentry"} {
		got1, got2 := list(cl1, spelling), list(cl2, spelling)
		slices.Sort(got1)
		slices.Sort(got2)
		want1, want2 := []string{a4, a6}, []string{b4, b6}
		slices.Sort(want1)
		slices.Sort(want2)
		// The controls: each sees its own rows, both families.
		if !slices.Equal(got1, want1) || !slices.Equal(got2, want2) {
			t.Errorf("%s: pm1 %v want %v; pm2 %v want %v", spelling, got1, want1, got2, want2)
		}
		// The denials: nothing of the other's.
		for _, id := range got1 {
			if id == b4 || id == b6 {
				t.Errorf("pm1 was shown pm2's entry %s", id)
			}
		}
		for _, id := range got2 {
			if id == a4 || id == a6 {
				t.Errorf("pm2 was shown pm1's entry %s", id)
			}
		}
	}
	// A path it never published under is empty, however the other addon's rows are spread.
	if got := list(cl1, "/firewall/port-map"); len(got) != 0 {
		t.Errorf("a path with no published rows: %v", got)
	}
	// Withdrawing one takes it out of the list, so a reconcile converges.
	if code, body := do(t, cl1, http.MethodDelete, "/rest/managed/firewall/port-map/entry/"+a4, ""); code != http.StatusOK {
		t.Fatalf("withdraw: %d %s", code, body)
	}
	if got := list(cl1, entry); !slices.Equal(got, []string{a6}) {
		t.Errorf("after the withdraw: %v", got)
	}
	if got := list(cl2, entry); len(got) != 2 {
		t.Errorf("pm2 lost entries to pm1's withdraw: %v", got)
	}
	// A call with no path, and the wrong method, are refused.
	if code, _ := do(t, cl1, http.MethodGet, "/addon/published", ""); code != http.StatusBadRequest {
		t.Errorf("no path: %d", code)
	}
	if code, _ := do(t, cl1, http.MethodPost, "/addon/published?path="+entry, "{}"); code != http.StatusNotFound {
		t.Errorf("POST: %d", code)
	}
}

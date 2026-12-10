package api_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"
)

func (s *streamBox) get(t *testing.T, path string) (int, []byte) {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", s.sock)
	}}}
	res, err := c.Get("http://flintwall" + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, b
}

// A tool that is a command (A-5500) says so in /rest/schema, runs and positional, for every surface to read; and
// REST is unchanged by it: the run's path and its named arguments are what they were, the bare word being the
// CLI's alone (a run with no address is still refused), and the path still answers a read with the last run's
// status, which the web interface's window shows.
func TestToolCommandMarksAndRESTUnchanged(t *testing.T) {
	s := newStreamBox(t)
	code, body := s.get(t, "/rest/schema")
	if code != 200 {
		t.Fatalf("schema: %d %s", code, body)
	}
	var doc struct {
		Objects []struct {
			Path    string `json:"path"`
			Runs    string `json:"runs"`
			Actions []struct {
				Name string `json:"name"`
				Args []struct {
					Name       string `json:"name"`
					Positional bool   `json:"positional"`
				} `json:"args"`
			} `json:"actions"`
		} `json:"objects"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, o := range doc.Objects {
		if o.Path != "/tool/ping" && o.Path != "/tool/traceroute" {
			continue
		}
		found++
		if o.Runs != "run" {
			t.Errorf("%s: runs %q", o.Path, o.Runs)
		}
		var pos []string
		for _, a := range o.Actions {
			for _, x := range a.Args {
				if x.Positional {
					pos = append(pos, a.Name+" "+x.Name)
				}
			}
		}
		if len(pos) != 1 || pos[0] != "run address" {
			t.Errorf("%s: positional %v", o.Path, pos)
		}
	}
	if found != 2 {
		t.Fatalf("found %d of the two tools", found)
	}
	// The run, by its path and names, on both families.
	for _, addr := range []string{"192.0.2.1", "2001:db8::1"} {
		res := s.post(t, pingRun, map[string]any{"address": addr, "count": 1}, nil)
		res.Body.Close()
		if res.StatusCode != 200 {
			t.Errorf("run %s: %d", addr, res.StatusCode)
		}
		if err := s.ended(t, 5*time.Second); err != nil {
			t.Errorf("run %s ended with %v", addr, err)
		}
	}
	// Control: REST takes no bare word; a run with no address is refused.
	res := s.post(t, pingRun, map[string]any{"count": 1}, nil)
	res.Body.Close()
	if res.StatusCode == 200 {
		t.Error("a run with no address was taken")
	}
	if code, body := s.get(t, "/rest/tool/ping"); code != 200 {
		t.Errorf("the read of the last run: %d %s", code, body)
	}
}

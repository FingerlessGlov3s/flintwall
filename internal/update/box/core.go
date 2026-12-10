package box

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"flintwall.org/flintwall/internal/update/trial"
)

// CoreStatus is the core's own word on itself, from GET /rest/status.
type CoreStatus struct {
	Running  int  `json:"running"`
	Head     int  `json:"head"`
	InFlight *int `json:"in-flight,omitempty"`
	Safe     any  `json:"safe-mode,omitempty"`
	Confirm  any  `json:"confirm,omitempty"`
	Alarms   []struct {
		Kind   string `json:"kind"`
		Detail string `json:"detail"`
	} `json:"alarms"`
}

// Core is what fw-update asks the core.
type Core interface {
	Status(ctx context.Context) (CoreStatus, error)
	Rows(ctx context.Context, path string) ([]map[string]any, error)
	RowStatus(ctx context.Context, path, row string) (map[string]any, error)
}

// SocketCore asks the core over its Unix socket, as root, which the core's peer check lets read.
type SocketCore struct {
	Socket  string
	Timeout time.Duration
}

func (c SocketCore) get(ctx context.Context, path string, v any) error {
	t := c.Timeout
	if t == 0 {
		t = 5 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", c.Socket)
	}}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://core"+path, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s: %s", path, resp.Status, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, v)
}

func restPath(path string, parts ...string) string {
	p := "/rest" + path
	for _, x := range parts {
		p += "/" + url.PathEscape(x)
	}
	return p
}

// Status implements Core.
func (c SocketCore) Status(ctx context.Context) (CoreStatus, error) {
	var s CoreStatus
	return s, c.get(ctx, "/rest/status", &s)
}

// Rows implements Core.
func (c SocketCore) Rows(ctx context.Context, path string) ([]map[string]any, error) {
	var v struct {
		Rows []map[string]any `json:"rows"`
	}
	return v.Rows, c.get(ctx, restPath(path), &v)
}

// RowStatus implements Core.
func (c SocketCore) RowStatus(ctx context.Context, path, row string) (map[string]any, error) {
	var v map[string]any
	return v, c.get(ctx, restPath(path, row, "status"), &v)
}

// WatchedItem is one kind of thing the trial watches.
type WatchedItem struct {
	Kind, Path, Field, Want, Family string
}

// Watched are the things that were healthy before an update and that the trial expects back,
// with the status field that says so and the value it has when healthy (09-updates.md, "Health
// check"). WireGuard has no up or down of its own: a route check through it is how it's watched.
var Watched = []WatchedItem{
	{"route-check", "/routing/check", "state", "up", ""},
	{"pppoe", "/interface/pppoe-client", "status", "connected", ""},
	{"l2tp", "/interface/l2tp-client", "status", "connected", ""},
	{"dhcp", "/ip/dhcp-client", "status", "bound", "ipv4"},
	{"dhcp6", "/ipv6/dhcp-client", "status", "bound", "ipv6"},
	{"prefix", "/ipv6/pool", "state", "delegated", "ipv6"},
}

// WatchedFor is Watched, and with health-include-addons the addons too: one that was running before
// the reboot has to be running after it. Without it the addons are listed and never a reason to
// revert.
func WatchedFor(s trial.Settings) []WatchedItem {
	out := slices.Clone(Watched)
	if s.IncludeAddons {
		out = append(out, WatchedItem{"addon", "/system/addon", "state", "running", ""})
	}
	return out
}

func rowName(r map[string]any) (id, name string) {
	id, _ = r["id"].(string)
	name, _ = r["name"].(string)
	if name == "" {
		name = id
	}
	return id, name
}

// asString reads a status value, which may be a string or a list of them.
func asString(v any) string {
	switch x := v.(type) {
	case string:
		return x
	case nil:
		return ""
	case []any:
		var s []string
		for _, e := range x {
			s = append(s, fmt.Sprint(e))
		}
		return strings.Join(s, " ")
	}
	return fmt.Sprint(v)
}

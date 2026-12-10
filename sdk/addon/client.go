// Package addon is the Go SDK for Flintwall addons (Apache-2.0, as sdk/LICENSE says, so an addon
// can carry any licence). An addon talks to the box through its own API socket, whose path is in
// FLINTWALL_API: it reads what its manifest's read scopes allow, writes the fields its config
// grants it, publishes rows, and says when it's ready, how it is, and what to log.
//
// The fake package beside it serves the same API in memory, so an addon's tests run with no box.
package addon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Client talks to the box.
type Client struct {
	http *http.Client
	base string
	// dial opens a raw connection to the API, for the event connection.
	dial func(ctx context.Context) (net.Conn, error)
}

// New connects to the socket in FLINTWALL_API ("unix:/run/flintwall/api.sock").
func New() (*Client, error) {
	v := os.Getenv("FLINTWALL_API")
	p, ok := strings.CutPrefix(v, "unix:")
	if !ok || p == "" {
		return nil, errors.New("FLINTWALL_API isn't set to unix:<path>: is this running as an addon?")
	}
	return Dial(p), nil
}

// Dial connects to a socket path.
func Dial(path string) *Client {
	dial := func(ctx context.Context) (net.Conn, error) { return (&net.Dialer{}).DialContext(ctx, "unix", path) }
	return &Client{base: "http://addon", dial: dial, http: &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", path)
		}}}}
}

// NewHTTP uses an HTTP client and base URL, as the fake server's test client is.
func NewHTTP(c *http.Client, base string) *Client {
	base = strings.TrimSuffix(base, "/")
	dial := func(ctx context.Context) (net.Conn, error) {
		u, err := url.Parse(base)
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", u.Host)
	}
	return &Client{http: c, base: base, dial: dial}
}

// Error is a refusal from the box, with its status and the problems it named.
type Error struct {
	Status   int
	Problems []Problem
}

// Problem is one thing the box refused.
type Problem struct {
	Code    string `json:"code"`
	Path    string `json:"path,omitempty"`
	Field   string `json:"field,omitempty"`
	Rule    string `json:"rule,omitempty"`
	Message string `json:"message"`
}

func (e *Error) Error() string {
	if len(e.Problems) == 0 {
		return fmt.Sprintf("refused with HTTP %d", e.Status)
	}
	p := e.Problems[0]
	return fmt.Sprintf("refused with HTTP %d: %s %s: %s", e.Status, p.Code, p.Field, p.Message)
}

// RateLimited reports whether the box refused for the addon's write-rate: wait and try again.
func RateLimited(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusTooManyRequests
}

// Conflict reports whether a write's if-revision was stale: read again and decide again.
func Conflict(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusConflict
}

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	if err := checkSegments(path); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		e := &Error{Status: resp.StatusCode}
		var wrap struct {
			Problems []Problem `json:"problems"`
		}
		if json.Unmarshal(b, &wrap) == nil {
			e.Problems = wrap.Problems
		}
		return e
	}
	if out != nil && len(b) > 0 {
		return json.Unmarshal(b, out)
	}
	return nil
}

// Ready says the addon has started and is working. Until it's called, the box counts the start
// as not done, and after start-timeout stops it.
func (c *Client) Ready(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/addon/ready", nil, nil)
}

// Status says how the addon is, shown as its reported status. failed=true asks the box to stop and
// restart it, as a crash would.
func (c *Client) Status(ctx context.Context, status string, failed bool) error {
	return c.do(ctx, http.MethodPost, "/addon/status", map[string]any{"status": status, "failed": failed}, nil)
}

// Log writes a line to the addon log topic. The level is debug, info, warn or error; any other is
// refused (400). The box records error as a warning: an addon's error is not the box's own.
func (c *Client) Log(ctx context.Context, level, message string) error {
	return c.do(ctx, http.MethodPost, "/addon/log", map[string]string{"level": level, "message": message}, nil)
}

// checkSegments refuses a path with a "." or ".." segment, in any spelling: the box cleans a path, so
// one would reach another object than the caller named.
func checkSegments(path string) error {
	p, _, _ := strings.Cut(path, "?")
	for _, seg := range strings.Split(p, "/") {
		u, err := url.PathUnescape(seg)
		if err != nil {
			return fmt.Errorf("addon: the path %q isn't valid: %w", path, err)
		}
		// A segment that decodes to something with a slash in it is checked in its parts too.
		for _, part := range strings.Split(u, "/") {
			if part == "." || part == ".." {
				return fmt.Errorf("addon: the path %q has a \".\" or \"..\" segment", path)
			}
		}
	}
	return nil
}

func escape(path string) string {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return "/" + strings.Join(parts, "/")
}

// Rows reads an object's rows, as the box has them now.
func (c *Client) Rows(ctx context.Context, path string) ([]map[string]any, error) {
	var out struct {
		Rows []map[string]any `json:"rows"`
	}
	err := c.do(ctx, http.MethodGet, "/rest"+escape(path), nil, &out)
	return out.Rows, err
}

// KernelRows reads what the kernel has for an object now, rows no config asked for included, such
// as /ip/address with each address's flags (temporary, deprecated, tentative): the object's
// ?view=kernel.
func (c *Client) KernelRows(ctx context.Context, path string) ([]map[string]any, error) {
	var out struct {
		Rows []map[string]any `json:"rows"`
	}
	err := c.do(ctx, http.MethodGet, "/rest"+escape(path)+"?view=kernel", nil, &out)
	return out.Rows, err
}

// Row reads one row by its name or id, or a singleton's row with an empty selector.
func (c *Client) Row(ctx context.Context, path, selector string) (map[string]any, error) {
	p := "/rest" + escape(path)
	if selector != "" {
		p += "/" + url.PathEscape(selector)
	}
	var out map[string]any
	return out, c.do(ctx, http.MethodGet, p, nil, &out)
}

// ReadStatus reads one row's live status, such as a WireGuard peer's last-handshake-age, by its name
// or id, or a singleton's with an empty selector.
func (c *Client) ReadStatus(ctx context.Context, path, selector string) (map[string]any, error) {
	p := "/rest" + escape(path)
	if selector != "" {
		p += "/" + url.PathEscape(selector)
	}
	var out map[string]any
	return out, c.do(ctx, http.MethodGet, p+"/status", nil, &out)
}

// ReportRow is the addon's status of a row of its own objects, by the row's id: the fields its
// manifest declares for that object, such as a tunnel's server. What it last reported is what the
// row's status shows, until it stops.
func (c *Client) ReportRow(ctx context.Context, path, id string, status map[string]any) error {
	return c.do(ctx, http.MethodPost, "/addon/row-status", map[string]any{"path": path, "row": id, "status": status}, nil)
}

// Notify asks the box to send a webhook to the URL its operator set in field of one of the addon's
// own rows, such as a tunnel's notify-url, with event and data in the body. The addon never names
// the URL. Needs notify in the manifest. It returns the delivery's id, which the webhook carries.
func (c *Client) Notify(ctx context.Context, path, row, field, event string, data map[string]string) (string, error) {
	var out struct {
		Delivery string `json:"delivery"`
	}
	err := c.do(ctx, http.MethodPost, "/addon/notify", map[string]any{"path": path, "row": row, "field": field, "event": event, "data": data}, &out)
	return out.Delivery, err
}

// SetPorts replaces the ports of a dynamic service granted to the addon: one of its config rows
// names the service in a set-ports grant, and the service's owner is the addon. No commit; the
// operator's own rules name the service with dst-service. Empty ports close it. Needs set-ports in
// the manifest.
func (c *Client) SetPorts(ctx context.Context, service string, ports []string) error {
	if ports == nil {
		ports = []string{}
	}
	return c.do(ctx, http.MethodPost, "/addon/set-ports", map[string]any{"service": service, "ports": ports}, nil)
}

// Result is what a managed write did.
type Result struct {
	ID       string `json:"id,omitempty"`
	Revision int64  `json:"revision,omitempty"`
}

// Set writes fields the addon has a claim on, on one row, with no commit. A nil value gives the
// field back to config. With ifRevision, a write from a stale read is refused (Conflict); with nil
// it is a blind write that replaces whatever is there, so pass the revision of the row you read
// when another writer might have changed it.
func (c *Client) Set(ctx context.Context, path, row string, fields map[string]any, ifRevision *int64) (Result, error) {
	p := "/rest/managed" + escape(path)
	if row != "" {
		p += "/" + url.PathEscape(row)
	}
	if ifRevision != nil {
		p += "?if-revision=" + strconv.FormatInt(*ifRevision, 10)
	}
	var r Result
	return r, c.do(ctx, http.MethodPatch, p, fields, &r)
}

// Publish adds a row the addon owns, such as a peer on its tunnel. It returns the row's id.
func (c *Client) Publish(ctx context.Context, path string, fields map[string]any) (Result, error) {
	var r Result
	return r, c.do(ctx, http.MethodPost, "/rest/managed"+escape(path), fields, &r)
}

// Withdraw removes a published row.
func (c *Client) Withdraw(ctx context.Context, path, id string) error {
	return c.do(ctx, http.MethodDelete, "/rest/managed"+escape(path)+"/"+url.PathEscape(id), nil, nil)
}

// Published lists the ids of the rows this addon has published under a path, as the box holds them
// now. Only its own: another addon's rows under the same path are never in the answer. An addon
// that keeps its rows' ids can use it to find one it lost, such as after its state was deleted,
// and withdraw it.
func (c *Client) Published(ctx context.Context, path string) ([]string, error) {
	var out struct {
		IDs []string `json:"ids"`
	}
	err := c.do(ctx, http.MethodGet, "/addon/published?path="+url.QueryEscape(path), nil, &out)
	return out.IDs, err
}
